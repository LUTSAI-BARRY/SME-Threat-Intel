import json
import os
import random
from datetime import datetime, timezone

# The project folder is one level above the simulator folder
PROJECT_FOLDER = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
THREATS_FILE = os.path.join(PROJECT_FOLDER, "feeds", "threat_ips.json")
OUTPUT_FILE = os.path.join(PROJECT_FOLDER, "simulator", "traffic_logs.json")

SME_HOSTS = [
    "reception-pc.savannacorp.local",
    "accounts-pc.savannacorp.local",
    "manager-laptop.savannacorp.local",
    "ceo-laptop.savannacorp.local",
    "server01.savannacorp.local"
]

INTERNAL_IPS = [
    "192.168.1.10", "192.168.1.11", "192.168.1.12",
    "192.168.1.13", "192.168.1.14", "192.168.1.100"
]

BENIGN_DESTINATIONS = [
    "8.8.8.8", "1.1.1.1", "142.250.185.78",
    "20.190.151.68", "52.96.189.130", "196.201.214.5"
]

PROTOCOLS = ["TCP", "UDP", "HTTPS", "HTTP", "DNS"]

def load_threat_ips():
    with open(THREATS_FILE, encoding="utf-8") as f:
        return [e["ip"] for e in json.load(f)]

def now():
    return datetime.now(timezone.utc).isoformat()

def generate_benign_traffic(count=50):
    events = []
    for _ in range(count):
        events.append({
            "timestamp": now(),
            "event_type": "network_connection",
            "severity": "INFO",
            "src_host": random.choice(SME_HOSTS),
            "src_ip": random.choice(INTERNAL_IPS),
            "dst_ip": random.choice(BENIGN_DESTINATIONS),
            "protocol": random.choice(PROTOCOLS),
            "port": random.choice([80, 443, 53, 25, 587]),
            "bytes_sent": random.randint(100, 5000),
            "alert": None
        })
    return events

def generate_malicious_traffic(threat_ips, count=15):
    events = []
    scenarios = [
        {"type": "c2_beacon", "severity": "CRITICAL", "port": 443, "desc": "C2 beacon to known malware IP"},
        {"type": "data_exfil", "severity": "CRITICAL", "port": 4444, "desc": "Possible data exfiltration"},
        {"type": "malware_download", "severity": "HIGH", "port": 80, "desc": "Malware download attempt"},
        {"type": "ransomware_c2", "severity": "CRITICAL", "port": 8080, "desc": "Ransomware C2 communication"},
        {"type": "botnet_checkin", "severity": "HIGH", "port": 6667, "desc": "Botnet checkin detected"},
    ]
    for _ in range(count):
        scenario = random.choice(scenarios)
        threat_ip = random.choice(threat_ips)
        host = random.choice(SME_HOSTS)
        events.append({
            "timestamp": now(),
            "event_type": scenario["type"],
            "severity": scenario["severity"],
            "src_host": host,
            "src_ip": random.choice(INTERNAL_IPS),
            "dst_ip": threat_ip,
            "protocol": "TCP",
            "port": scenario["port"],
            "bytes_sent": random.randint(500, 50000),
            "alert": f"{scenario['severity']}: {scenario['desc']} from {host} to {threat_ip}"
        })
    return events

def run_simulator():
    print("Savanna Corp SME Network Traffic Simulator")
    threat_ips = load_threat_ips()
    print(f"Loaded {len(threat_ips)} threat IPs")

    all_events = []
    all_events.extend(generate_benign_traffic(50))
    all_events.extend(generate_malicious_traffic(threat_ips, 15))
    random.shuffle(all_events)

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        for e in all_events:
            f.write(json.dumps(e) + "\n")

    alerts = [e for e in all_events if e["alert"]]
    print(f"Generated {len(all_events)} events ({len(alerts)} malicious)")
    for a in alerts[:5]:
        print(f"  [{a['severity']}] {a['alert']}")
    print(f"Saved to {OUTPUT_FILE}")
    return all_events

if __name__ == "__main__":
    run_simulator()