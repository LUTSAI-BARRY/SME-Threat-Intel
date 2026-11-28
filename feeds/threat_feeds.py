import json
import os
from datetime import datetime, timezone

import requests

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
OUTPUT_PATH = os.path.join(BASE_DIR, "threat_ips.json")
THREATFOX_KEY = os.environ.get("ABUSE_CH_AUTH_KEY")
TIMEOUT = 10


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def fetch_threatfox(days=1, limit=50):
    """Malware IOCs from abuse.ch ThreatFox. Requires an Auth-Key."""
    if not THREATFOX_KEY:
        print("[!] ABUSE_CH_AUTH_KEY not set, skipping ThreatFox")
        return []
    try:
        r = requests.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            json={"query": "get_iocs", "days": days},
            headers={"Auth-Key": THREATFOX_KEY},
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        data = r.json()
    except (requests.RequestException, ValueError) as e:
        print(f"[!] ThreatFox request failed: {e}")
        return []

    if data.get("query_status") != "ok":
        print(f"[!] ThreatFox returned status: {data.get('query_status')}")
        return []

    entries = []
    for ioc in data.get("data", [])[:limit]:
        if ioc.get("ioc_type") != "ip:port":
            continue
        entries.append({
            "ip": ioc["ioc"].split(":")[0],
            "malware": ioc.get("malware_printable", "Unknown"),
            "confidence": ioc.get("confidence_level", 0),
            "source": "abuse.ch ThreatFox",
            "first_seen": now_iso(),
        })
    print(f"[+] ThreatFox: {len(entries)} IPs")
    return entries


def fetch_feodo(limit=30):
    """Botnet C2 IPs from Feodo Tracker."""
    try:
        r = requests.get(
            "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
            timeout=TIMEOUT,
        )
        r.raise_for_status()
        data = r.json()
    except (requests.RequestException, ValueError) as e:
        print(f"[!] Feodo Tracker request failed: {e}")
        return []

    # Accept either a plain list or a wrapped object.
    records = data if isinstance(data, list) else data.get("results", [])

    entries = []
    for rec in records[:limit]:
        ip = rec.get("ip_address")
        if not ip:
            continue
        entries.append({
            "ip": ip,
            "malware": rec.get("malware", "Botnet C2"),
            "confidence": 90,
            "source": "Feodo Tracker",
            "first_seen": now_iso(),
        })
    print(f"[+] Feodo Tracker: {len(entries)} IPs")
    return entries


def load_all_feeds():
    all_ips = fetch_threatfox() + fetch_feodo()

    # Deduplicate by IP, keeping the first occurrence.
    seen = set()
    unique = []
    for entry in all_ips:
        if entry["ip"] not in seen:
            seen.add(entry["ip"])
            unique.append(entry)

    if not unique:
        print("[!] No live indicators loaded. The dashboard will show no feed matches.")

    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        json.dump(unique, f, indent=2)
    print(f"[*] Saved {len(unique)} unique threat IPs to {OUTPUT_PATH}")
    return unique


if __name__ == "__main__":
    load_all_feeds()
