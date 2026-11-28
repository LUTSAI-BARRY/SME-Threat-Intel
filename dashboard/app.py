import json
import os
from datetime import datetime

from flask import Flask, render_template_string

# The project folder is one level above the dashboard folder
PROJECT_FOLDER = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LOGS_FILE = os.path.join(PROJECT_FOLDER, "simulator", "traffic_logs.json")
THREATS_FILE = os.path.join(PROJECT_FOLDER, "feeds", "threat_ips.json")

app = Flask(__name__)

PAGE = """
<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <meta http-equiv="refresh" content="30">
  <title>SME Threat Intelligence Dashboard</title>
  <style>
    body { background: #0a0e1a; color: #e0e6f0; font-family: Segoe UI, sans-serif; margin: 0; padding: 30px; }
    h1 { color: #00d4ff; margin-bottom: 5px; }
    h2 { color: #00d4ff; font-size: 1.1em; margin-top: 30px; }
    .subtitle { color: #7a8fa6; margin-bottom: 25px; }
    .stats { display: flex; gap: 15px; }
    .card { background: #1a1f35; border-radius: 8px; padding: 20px; flex: 1; }
    .card .number { font-size: 2em; font-weight: bold; color: #00d4ff; }
    .card .label { color: #7a8fa6; font-size: 0.9em; }
    table { width: 100%; border-collapse: collapse; background: #1a1f35; }
    th, td { padding: 10px; text-align: left; border-bottom: 1px solid #0d1b2a; font-size: 0.9em; }
    th { color: #7a8fa6; font-size: 0.8em; text-transform: uppercase; }
    .CRITICAL { color: #ff4757; font-weight: bold; }
    .HIGH { color: #ffa502; font-weight: bold; }
    .INFO { color: #00d4ff; }
    .empty { color: #7a8fa6; padding: 20px; background: #1a1f35; }
  </style>
</head>
<body>
  <h1>SME Threat Intelligence Dashboard</h1>
  <div class="subtitle">GuardZen | {{ feed_count }} threat IPs loaded | Updated {{ timestamp }}</div>

  <div class="stats">
    <div class="card"><div class="number">{{ total_events }}</div><div class="label">Total events</div></div>
    <div class="card"><div class="number">{{ alerts|length }}</div><div class="label">Alerts</div></div>
    <div class="card"><div class="number">{{ matched_count }}</div><div class="label">Matched threat IPs</div></div>
  </div>

  <h2>Alerts</h2>
  {% if alerts %}
  <table>
    <tr><th>Time</th><th>Severity</th><th>Host</th><th>Source IP</th><th>Destination IP</th><th>Details</th></tr>
    {% for a in alerts %}
    <tr>
      <td>{{ a.timestamp }}</td>
      <td class="{{ a.severity }}">{{ a.severity }}</td>
      <td>{{ a.host }}</td>
      <td>{{ a.src_ip }}</td>
      <td>{{ a.dst_ip }}</td>
      <td>{{ a.details }}</td>
    </tr>
    {% endfor %}
  </table>
  {% else %}
  <div class="empty">No alerts yet.</div>
  {% endif %}

  <h2>Host summary</h2>
  <table>
    <tr><th>Host</th><th>Total events</th><th>Flagged</th></tr>
    {% for host, s in hosts.items() %}
    <tr><td>{{ host }}</td><td>{{ s.total }}</td><td>{{ s.flagged }}</td></tr>
    {% endfor %}
  </table>
</body>
</html>
"""


def load_events():
    """Read the traffic log. Each line is one event in JSON format."""
    events = []
    if not os.path.exists(LOGS_FILE):
        print("Could not find traffic_logs.json")
        return events

    with open(LOGS_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                print("Skipped a line that is not valid JSON")
    return events


def load_threats():
    """Read the threat IPs and return them in a dictionary, keyed by IP."""
    if not os.path.exists(THREATS_FILE):
        print("Could not find threat_ips.json. Run feeds\\threat_feeds.py first.")
        return {}

    with open(THREATS_FILE, encoding="utf-8") as f:
        threats = json.load(f)
    return {item["ip"]: item for item in threats}


def build_report(events, threats):
    """Check each event against the threat list and build the alerts and host totals."""
    alerts = []
    hosts = {}
    matched_ips = set()

    for event in events:
        host = event.get("src_host", "unknown")
        if host not in hosts:
            hosts[host] = {"total": 0, "flagged": 0}
        hosts[host]["total"] += 1

        # Does the source or destination IP appear in the threat list?
        threat = None
        for ip in (event.get("dst_ip"), event.get("src_ip")):
            if ip and ip in threats:
                threat = threats[ip]
                matched_ips.add(ip)
                break

        simulator_alert = event.get("alert")
        if not simulator_alert and threat is None:
            continue

        hosts[host]["flagged"] += 1

        if threat:
            severity = "HIGH"
            details = f"Known {threat.get('malware', 'threat')} address ({threat.get('source', 'feed')})"
        else:
            severity = event.get("severity", "INFO")
            details = simulator_alert if isinstance(simulator_alert, str) else "Flagged by simulator"

        alerts.append({
            "timestamp": str(event.get("timestamp", ""))[:19],
            "severity": severity,
            "host": host,
            "src_ip": event.get("src_ip", ""),
            "dst_ip": event.get("dst_ip", ""),
            "details": details[:80],
        })

    alerts.sort(key=lambda a: a["timestamp"], reverse=True)
    return alerts, hosts, matched_ips


@app.route("/")
def dashboard():
    events = load_events()
    threats = load_threats()
    alerts, hosts, matched_ips = build_report(events, threats)

    return render_template_string(
        PAGE,
        alerts=alerts,
        hosts=hosts,
        total_events=len(events),
        matched_count=len(matched_ips),
        feed_count=len(threats),
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )


if __name__ == "__main__":
    print("Dashboard running at http://localhost:5000")
    app.run(debug=False, port=5000)