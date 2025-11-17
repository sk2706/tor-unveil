import json
import os
from datetime import datetime
import geoip2.database
from geopy.geocoders import Nominatim

RELAYS_PATH = "data/tor_relays.json"
GEO_CITY_DB = "data/geoip/GeoLite2-City.mmdb"
GEO_ASN_DB  = "data/geoip/GeoLite2-ASN.mmdb"
CACHE_PATH = "data/geo_cache.json"

geolocator = Nominatim(user_agent="tor-unveil")

# ---------------------------------------------------------
# AUTO DATACENTER LOCATION MAP
# ---------------------------------------------------------
DATACENTER_MAP = {
    "24940": {  # Hetzner
        "name": "Hetzner Online GmbH",
        "cities": [
            ("Falkenstein", 50.4777, 12.3649),
            ("Nuremberg", 49.4521, 11.0767),
            ("Helsinki", 60.1699, 24.9384)
        ]
    },
    "16276": {  # OVH
        "name": "OVH SAS",
        "cities": [
            ("Frankfurt am Main", 50.1109, 8.6821),
            ("Gravelines", 50.9871, 2.1285),
            ("Strasbourg", 48.5734, 7.7521)
        ]
    },
    "58212": {  # Dataforest
        "name": "Dataforest GmbH",
        "cities": [
            ("Frankfurt am Main", 50.1109, 8.6821)
        ]
    },
    "13030": {  # Init7
        "name": "Init7",
        "cities": [
            ("Zurich", 47.3769, 8.5417)
        ]
    },
    "49981": {  # Worldstream
        "name": "Worldstream",
        "cities": [
            ("Naaldwijk", 52.0037, 4.2103)
        ]
    },
    "39392": {  # SuperNetwork
        "name": "SuperNetwork",
        "cities": [
            ("Prague", 50.0755, 14.4378)
        ]
    }
}

# ---------------------------------------------------------
# CACHE HELPERS
# ---------------------------------------------------------
def load_cache():
    if not os.path.exists(CACHE_PATH):
        return {}
    return json.load(open(CACHE_PATH))

def save_cache(cache):
    json.dump(cache, open(CACHE_PATH, "w"), indent=4)

geo_cache = load_cache()

# ---------------------------------------------------------
# REVERSE GEO: lat/lon → nearest city name (fallback)
# ---------------------------------------------------------
def reverse_city(lat, lon):
    try:
        loc = geolocator.reverse((lat, lon), timeout=5, language="en")
        if loc and loc.raw and "address" in loc.raw:
            addr = loc.raw["address"]
            return (
                addr.get("city") or
                addr.get("town") or
                addr.get("village") or
                addr.get("state") or
                None
            )
    except:
        pass
    return None

# ---------------------------------------------------------
# GEO LOOKUP
# ---------------------------------------------------------
def geo_lookup(ip):
    if ip in geo_cache:
        return geo_cache[ip]

    info = {
        "country": None,
        "city": None,
        "lat": None,
        "lon": None,
        "asn": None,
        "asn_org": None
    }

    try:
        cdb = geoip2.database.Reader(GEO_CITY_DB)
        adb = geoip2.database.Reader(GEO_ASN_DB)

        city = cdb.city(ip)
        asn  = adb.asn(ip)

        info["country"]  = city.country.name
        info["city"]     = city.city.name
        info["lat"]      = city.location.latitude
        info["lon"]      = city.location.longitude
        info["asn"]      = asn.autonomous_system_number
        info["asn_org"]  = asn.autonomous_system_organization

    except:
        pass

    # ---------------------------------------------------------
    # DATACENTER FALLBACK (ASN → Known datacenter city)
    # ---------------------------------------------------------
    asn_str = str(info.get("asn"))
    if info["city"] is None and asn_str in DATACENTER_MAP:
        dc_city, dc_lat, dc_lon = DATACENTER_MAP[asn_str]["cities"][0]
        info["city"] = dc_city
        info["lat"] = dc_lat
        info["lon"] = dc_lon

    # ---------------------------------------------------------
    # REVERSE-GEO fallback (lat/lon → city)
    # ---------------------------------------------------------
    if info["city"] is None and info["lat"] and info["lon"]:
        info["city"] = reverse_city(info["lat"], info["lon"])

    geo_cache[ip] = info
    save_cache(geo_cache)
    return info

# ---------------------------------------------------------
# LOAD RELAYS
# ---------------------------------------------------------
def load_relays():
    return json.load(open(RELAYS_PATH))

def extract_ipv4(r):
    ips=[]
    for a in r.get("or_addresses", []):
        if "[" not in a:
            ips.append(a.split(":")[0])
    for a in r.get("exit_addresses", []):
        if "[" not in a:
            ips.append(a.split(":")[0])
    return list(dict.fromkeys(ips))

# ---------------------------------------------------------
# SCORING MODEL
# ---------------------------------------------------------
def score_guard(r, event_time, max_bw, max_gp, max_cw):
    bw = (r.get("bandwidth",0)/max_bw) if max_bw else 0
    gp = (r.get("guard_probability",0)/max_gp) if max_gp else 0
    cw = (r.get("consensus_weight",0)/max_cw) if max_cw else 0

    # time factor
    tf = 0
    try:
        last = datetime.strptime(r["last_seen"][:19], "%Y-%m-%d %H:%M:%S")
        diff = abs((event_time - last).total_seconds())
        if diff < 6*3600:
            tf = 1 - diff/(6*3600)
    except:
        pass

    return round(
        0.35*gp + 0.25*cw + 0.20*bw + 0.15*tf + 0.05,
        3
    )

# ---------------------------------------------------------
# MAIN FUNCTION
# ---------------------------------------------------------
def correlate(exit_ip, timestamp):
    relays = load_relays()

    try:
        t = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")
    except:
        return {"error": "Invalid timestamp"}

    # EXIT RELAYS
    exits = [r for r in relays if exit_ip in extract_ipv4(r) and "Exit" in r["flags"]]
    if not exits:
        return {"is_tor_exit": False, "exit_ip": exit_ip}

    guards = [r for r in relays if "Guard" in r["flags"]]

    max_bw = max(g.get("bandwidth",0) for g in guards)
    max_gp = max(g.get("guard_probability",0) for g in guards)
    max_cw = max(g.get("consensus_weight",0) for g in guards)

    ranked = []
    for g in guards:
        ips = extract_ipv4(g)
        if not ips: continue

        score = score_guard(g, t, max_bw, max_gp, max_cw)
        ranked.append({
            "ip": ips[0],
            "nickname": g["nickname"],
            "score": score,
            "country": g["country"],
            "flags": g["flags"]
        })

    ranked.sort(key=lambda x: x["score"], reverse=True)

    # GEO ENRICH TOP 20
    enriched=[]
    for g in ranked[:20]:
        g.update(geo_lookup(g["ip"]))
        enriched.append(g)

    return {
        "is_tor_exit": True,
        "exit_ip": exit_ip,
        "timestamp": timestamp,
        "matched_exit_relays": exits,
        "best_entry_nodes": enriched[:10],
        "all_candidates": enriched
    }
