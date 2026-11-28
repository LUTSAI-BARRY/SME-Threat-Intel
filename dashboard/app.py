import json
import os
from datetime import datetime, timezone

from flask import Flask, render_template_string

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.abspath(os.path.join(BASE_DIR, ".."))
LOGS_PATH = os.path.join(PROJECT_DIR, "simulator", "traffic_logs.json")
THREATS_PATH = os.path.join(PROJECT_DIR, "feeds", "threat_ips.json")

VALID_SEVERITIES = {"CRITICAL", "HIGH", "INFO"}

app = Flask(__name__)

# Keep your existing DASHBOARD_HTML string here, with the three edits listed below.
DASHBOARD_HTML = """
...your template...
"""


def load_events():
    """Read one JSON object per line from the traffic log."""
    events = []
    if not os.path.exists(LOGS_PATH):
        print(f"[!] Traffic logs not found at {LOGS_PATH}")
        return events
    with open(LOGS_PATH, encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                print(f"[!] Skipping malformed line {line_no}")
    return events


def load_threat_ips():
    """Load the feed output, keyed by IP for fast lookup."""
    if not os.path.exists(THREATS_PATH):
        print("[!] No threat feed file found. Run feeds/threat_feeds.py first.")
        return {}
    with open(THREATS_PATH, encoding="utf-8") as f:
        entries = json.load(f)
    return {entry["ip"]: entry for entry in entries if entry.get("ip")}


def build_view(events, threats):
    """Match events against the threat list and build the alert table and host stats."""
    alerts = []
    host_stats = {}
    matched_ips = set()

    for e in events:
        host = e.get("src_host", "unknown")
        stats = host_stats.setdefault(host, {"total": 0, "malicious": 0})
        stats["total"] += 1

        feed_hit, matched_ip = None, None
        for ip in (e.get("dst_ip"), e.get("src_ip")):
            if ip and ip in threats:
                feed_hit, matched_ip = threats[ip], ip
                break

        sim_alert = e.get("alert")
        if not sim_alert and not feed_hit:
            continue

        stats["malicious"] += 1
        if feed_hit:
            matched_ips.add(matched_ip)

        severity = e.get("severity")
        if severity not in VALID_SEVERITIES:
            severity = "HIGH" if feed_hit else "INFO"

        if isinstance(sim_alert, str):
            detail = sim_alert
        elif feed_hit:
            detail = f"Matches {feed_hit.get('malware', 'known threat')} ({feed_hit.get('source', 'feed')})"
        else:
            detail = "Flagged by simulator"

        alerts.append({
            "timestamp": str(e.get("timestamp", "")),
            "severity": severity,
            "src_host": host,
            "src_ip": e.get("src_ip", ""),
            "dst_ip": e.get("dst_ip", ""),
            "event_type": e.get("event_type") or ("THREAT_FEED_MATCH" if feed_hit else "UNKNOWN"),
            "detail": detail[:60],
        })

    alerts.sort(key=lambda a: a["timestamp"], reverse=True)
    return alerts, host_stats, matched_ips


@app.route("/")
def dashboard():
    events = load_events()
    threats = load_threat_ips()
    alerts, host_stats, matched_ips = build_view(events, threats)
    return render_template_string(
        DASHBOARD_HTML,
        alerts=alerts,
        critical_count=sum(a["severity"] == "CRITICAL" for a in alerts),
        high_count=sum(a["severity"] == "HIGH" for a in alerts),
        total_events=len(events),
        unique_threats=len(matched_ips),
        feed_count=len(threats),
        host_stats=host_stats,
        timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    )


if __name__ == "__main__":
    print("[*] SME Threat Intelligence Dashboard")
    print("[*] Open http://localhost:5000 in your browser")
    app.run(debug=False, host="0.0.0.0", port=5000)
