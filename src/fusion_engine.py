import math
from collections import defaultdict

"""
Fusion Engine: combines multiple events (and indirectly multiple cases)
to estimate the most probable attacker origin region.

We do this by:

1. For each event (exit_ip, timestamp), we call correlate(exit_ip, timestamp)
2. For each event we collect best_entry_nodes (top guards)
3. We group guards into "origin clusters" by:
   (ASN, ASN_ORG, Country, City)

4. For each cluster, we accumulate:
   - total_score: sum of guard scores
   - events_count: how many distinct events contributed
   - guards_count: how many distinct guards in that cluster

5. We compute a "fusion_score" per cluster:
   fusion_score = total_score * log(1 + events_count)

6. We then normalize fusion_score to 0..1 for a final "confidence".

This gives:
- The most probable ASN/datacenter/city the attacker entered TOR from
- A confidence value per origin cluster
"""


def fuse_case(events, correlate_func):
    """
    events: list of dicts:
      { "exit_ip": "...", "timestamp": "YYYY-MM-DD HH:MM:SS" }

    correlate_func: function(exit_ip, timestamp) -> correlation result dict

    Returns:
      {
        "clusters": [  # sorted by fusion_score descending
          {
            "cluster_id": int,
            "asn": ...,
            "asn_org": ...,
            "country": ...,
            "city": ...,
            "total_score": float,
            "events_count": int,
            "guards_count": int,
            "confidence": float
          },
          ...
        ],
        "event_details": [
          {
            "exit_ip": ...,
            "timestamp": ...,
            "guards": [
               {
                  "ip": ...,
                  "score": ...,
                  "asn": ...,
                  "asn_org": ...,
                  "country": ...,
                  "city": ...
               },
               ...
            ]
          },
          ...
        ]
      }
    """
    cluster_map = {}  # key -> stats
    guard_seen_per_cluster = defaultdict(set)
    event_details = []

    if not events:
        return {"clusters": [], "event_details": []}

    # Step 1: collect per-event guard info
    for ev in events:
        exit_ip = ev["exit_ip"]
        ts = ev["timestamp"]

        res = correlate_func(exit_ip, ts)
        if not res.get("is_tor_exit"):
            continue

        guards = res.get("best_entry_nodes", [])
        # Save per-event detail
        event_detail = {
            "exit_ip": exit_ip,
            "timestamp": ts,
            "guards": []
        }

        for g in guards:
            asn = g.get("asn")
            asn_org = g.get("asn_org")
            country = g.get("country")
            city = g.get("city")
            score = g.get("score", 0.0)
            ip = g.get("ip")

            cluster_key = (asn, asn_org, country, city)
            if cluster_key not in cluster_map:
                cluster_map[cluster_key] = {
                    "total_score": 0.0,
                    "events_count": 0,
                    "guards_count": 0
                }

            cluster_map[cluster_key]["total_score"] += score
            cluster_map[cluster_key]["events_count"] += 1
            guard_seen_per_cluster[cluster_key].add(ip)

            event_detail["guards"].append({
                "ip": ip,
                "score": score,
                "asn": asn,
                "asn_org": asn_org,
                "country": country,
                "city": city
            })

        event_details.append(event_detail)

    # Step 2: finalize stats
    clusters = []
    for idx, (key, stats) in enumerate(cluster_map.items()):
        asn, asn_org, country, city = key
        total_score = stats["total_score"]
        events_count = stats["events_count"]
        guards_count = len(guard_seen_per_cluster[key])

        # Fusion logic: more events that support this cluster -> higher
        # We use log to avoid too much domination by many events
        fusion_score = total_score * math.log(1 + events_count + 1e-9)

        clusters.append({
            "cluster_id": idx,
            "asn": asn,
            "asn_org": asn_org,
            "country": country,
            "city": city,
            "total_score": round(total_score, 3),
            "events_count": events_count,
            "guards_count": guards_count,
            "fusion_score": fusion_score
        })

    if not clusters:
        return {"clusters": [], "event_details": event_details}

    # Step 3: normalize fusion_score to 0..1
    max_fs = max(c["fusion_score"] for c in clusters)
    for c in clusters:
        if max_fs > 0:
            c["confidence"] = round(c["fusion_score"] / max_fs, 3)
        else:
            c["confidence"] = 0.0

    # Step 4: sort by fusion_score descending
    clusters.sort(key=lambda x: x["fusion_score"], reverse=True)

    return {
        "clusters": clusters,
        "event_details": event_details
    }
