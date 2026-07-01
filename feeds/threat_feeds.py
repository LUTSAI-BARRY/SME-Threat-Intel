import requests
import json
from datetime import datetime

def fetch_abuse_ch_malware_ips():
    """Fetch malware IPs from abuse.ch threatfox"""
    print("[*] Fetching malware IPs from abuse.ch...")
    try:
        r = requests.post("https://threatfox-api.abuse.ch/api/v1/",
            json={"query": "get_iocs", "days": 1},
            timeout=10)
        data = r.json()
        ips = []
        if data.get("query_status") == "ok":
            for ioc in data.get("data", [])[:50]:
                if ioc.get("ioc_type") == "ip:port":
                    ip = ioc["ioc"].split(":")[0]
                    ips.append({
                        "ip": ip,
                        "malware": ioc.get("malware_printable", "Unknown"),
                        "confidence": ioc.get("confidence_level", 0),
                        "source": "abuse.ch ThreatFox",
                        "timestamp": datetime.utcnow().isoformat()
                    })
        print(f"[+] Got {len(ips)} malware IPs from abuse.ch")
        return ips
    except Exception as e:
        print(f"[!] abuse.ch failed: {e} — using fallback")
        return get_fallback_ips()

def fetch_abuse_ch_botnet():
    """Fetch botnet C2 IPs from feodotracker"""
    print("[*] Fetching botnet C2s from Feodo Tracker...")
    try:
        r = requests.get("https://feodotracker.abuse.ch/downloads/ipblocklist.json", timeout=10)
        data = r.json()
        ips = []
        for entry in data.get("results", [])[:30]:
            ips.append({
                "ip": entry.get("ip_address"),
                "malware": entry.get("malware", "Botnet C2"),
                "confidence": 90,
                "source": "Feodo Tracker",
                "timestamp": datetime.utcnow().isoformat()
            })
        print(f"[+] Got {len(ips)} botnet C2 IPs")
        return ips
    except Exception as e:
        print(f"[!] Feodo Tracker failed: {e} — using fallback")
        return []

def get_fallback_ips():
    """Fallback known bad IPs for demo purposes"""
    return [
        {"ip": "185.220.101.45", "malware": "TrickBot", "confidence": 95, "source": "Fallback Intel", "timestamp": datetime.utcnow().isoformat()},
        {"ip": "91.215.85.209",  "malware": "Emotet",   "confidence": 90, "source": "Fallback Intel", "timestamp": datetime.utcnow().isoformat()},
        {"ip": "45.142.212.100", "malware": "Cobalt Strike", "confidence": 85, "source": "Fallback Intel", "timestamp": datetime.utcnow().isoformat()},
        {"ip": "194.165.16.77",  "malware": "QakBot",   "confidence": 88, "source": "Fallback Intel", "timestamp": datetime.utcnow().isoformat()},
        {"ip": "179.43.175.14",  "malware": "AsyncRAT", "confidence": 80, "source": "Fallback Intel", "timestamp": datetime.utcnow().isoformat()},
        {"ip": "95.173.136.70",  "malware": "RedLine",  "confidence": 85, "source": "Fallback Intel", "timestamp": datetime.utcnow().isoformat()},
        {"ip": "77.91.124.55",   "malware": "AgentTesla","confidence": 82, "source": "Fallback Intel", "timestamp": datetime.utcnow().isoformat()},
        {"ip": "185.234.218.23", "malware": "NjRAT",    "confidence": 79, "source": "Fallback Intel", "timestamp": datetime.utcnow().isoformat()},
    ]

def load_all_feeds():
    all_ips = []
    all_ips.extend(fetch_abuse_ch_malware_ips())
    all_ips.extend(fetch_abuse_ch_botnet())
    if not all_ips:
        all_ips.extend(get_fallback_ips())
    # Deduplicate
    seen = set()
    unique = []
    for entry in all_ips:
        if entry["ip"] not in seen:
            seen.add(entry["ip"])
            unique.append(entry)
    print(f"[*] Total unique threat IPs loaded: {len(unique)}")
    with open("/home/barry/sme-threat-intel/feeds/threat_ips.json", "w") as f:
        json.dump(unique, f, indent=2)
    print(f"[*] Saved to feeds/threat_ips.json")
    return unique

if __name__ == "__main__":
    load_all_feeds()
