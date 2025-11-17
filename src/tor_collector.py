import requests
import json
import os

RELAYS_PATH = "data/tor_relays.json"

def fetch_tor_relays():
    """
    Fetch live TOR relay metadata from Onionoo.

    We request extra fields:
    - guard_probability
    - exit_probability
    - consensus_weight
    - country

    These will be used in the advanced scoring model.
    """
    print("[*] Fetching latest TOR relay dataset from Onionoo...")

    url = (
        "https://onionoo.torproject.org/details"
        "?type=relay&running=true"
        "&fields="
        "fingerprint,nickname,flags,or_addresses,exit_addresses,"
        "last_seen,first_seen,bandwidth,guard_probability,"
        "exit_probability,consensus_weight,country"
    )

    resp = requests.get(url, timeout=40)
    resp.raise_for_status()
    data = resp.json()
    relays = data.get("relays", [])

    os.makedirs("data", exist_ok=True)
    with open(RELAYS_PATH, "w") as f:
        json.dump(relays, f, indent=4)

    print(f"[✔] Saved {len(relays)} relays into {RELAYS_PATH}")

if __name__ == "__main__":
    fetch_tor_relays()

