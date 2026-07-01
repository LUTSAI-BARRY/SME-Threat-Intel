
import json
import os
from flask import Flask, render_template_string
from datetime import datetime

app = Flask(__name__)

DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Savanna Corp — SME Threat Intelligence Dashboard</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { background: #0a0e1a; color: #e0e6f0; font-family: 'Segoe UI', sans-serif; }
        .header { background: linear-gradient(135deg, #1a1f35, #0d1b2a); padding: 20px 30px; border-bottom: 2px solid #00d4ff; display: flex; justify-content: space-between; align-items: center; }
        .header h1 { color: #00d4ff; font-size: 1.4em; }
        .header .subtitle { color: #7a8fa6; font-size: 0.85em; }
        .header .live { color: #00ff88; font-size: 0.8em; }
        .stats-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; padding: 20px 30px; }
        .stat-card { background: #1a1f35; border-radius: 8px; padding: 20px; border-left: 4px solid; }
        .stat-card.critical { border-color: #ff4757; }
        .stat-card.high { border-color: #ffa502; }
        .stat-card.total { border-color: #00d4ff; }
        .stat-card.threats { border-color: #a29bfe; }
        .stat-card .number { font-size: 2.5em; font-weight: bold; }
        .stat-card.critical .number { color: #ff4757; }
        .stat-card.high .number { color: #ffa502; }
        .stat-card.total .number { color: #00d4ff; }
        .stat-card.threats .number { color: #a29bfe; }
        .stat-card .label { color: #7a8fa6; font-size: 0.85em; margin-top: 5px; }
        .section { padding: 10px 30px 20px; }
        .section h2 { color: #00d4ff; font-size: 1em; margin-bottom: 15px; text-transform: uppercase; letter-spacing: 1px; }
        .alerts-table { width: 100%; border-collapse: collapse; background: #1a1f35; border-radius: 8px; overflow: hidden; }
        .alerts-table th { background: #0d1b2a; color: #7a8fa6; padding: 12px 15px; text-align: left; font-size: 0.8em; text-transform: uppercase; }
        .alerts-table td { padding: 12px 15px; border-bottom: 1px solid #0d1b2a; font-size: 0.85em; }
        .alerts-table tr:hover { background: #0d1b2a; }
        .badge { padding: 3px 10px; border-radius: 12px; font-size: 0.75em; font-weight: bold; }
        .badge.CRITICAL { background: #ff475722; color: #ff4757; border: 1px solid #ff4757; }
        .badge.HIGH { background: #ffa50222; color: #ffa502; border: 1px solid #ffa502; }
        .badge.INFO { background: #00d4ff22; color: #00d4ff; border: 1px solid #00d4ff; }
        .host-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 15px; }
        .host-card { background: #1a1f35; border-radius: 8px; padding: 15px; }
        .host-card .host-name { color: #00d4ff; font-size: 0.9em; margin-bottom: 10px; }
        .host-card .host-stat { display: flex; justify-content: space-between; color: #7a8fa6; font-size: 0.8em; margin-top: 5px; }
        .host-card .threat-bar { height: 4px; background: #0d1b2a; border-radius: 2px; margin-top: 8px; }
        .host-card .threat-fill { height: 100%; border-radius: 2px; background: linear-gradient(90deg, #ff4757, #ffa502); }
        .footer { text-align: center; padding: 20px; color: #7a8fa6; font-size: 0.8em; border-top: 1px solid #1a1f35; }
        .threat-ip { color: #ff4757; font-family: monospace; font-size: 0.85em; }
        .src-ip { color: #00ff88; font-family: monospace; font-size: 0.85em; }
    </style>
    <meta http-equiv="refresh" content="30">
</head>
<body>
    <div class="header">
        <div>
            <h1>&#x1F6E1; Savanna Corp — SME Threat Intelligence Dashboard</h1>
            <div class="subtitle">Real-time network threat detection | Guiardzen Cybersecurity Consultancy</div>
        </div>
        <div class="live">&#x25CF; LIVE | {{ timestamp }}</div>
    </div>

    <div class="stats-grid">
        <div class="stat-card critical">
            <div class="number">{{ critical_count }}</div>
            <div class="label">&#x1F534; CRITICAL Alerts</div>
        </div>
        <div class="stat-card high">
            <div class="number">{{ high_count }}</div>
            <div class="label">&#x1F7E0; HIGH Alerts</div>
        </div>
        <div class="stat-card total">
            <div class="number">{{ total_events }}</div>
            <div class="label">&#x1F4CA; Total Events</div>
        </div>
        <div class="stat-card threats">
            <div class="number">{{ unique_threats }}</div>
            <div class="label">&#x1F9A0; Unique Threat IPs</div>
        </div>
    </div>

    <div class="section">
        <h2>&#x26A0; Active Threat Alerts</h2>
        <table class="alerts-table">
            <thead>
                <tr>
                    <th>Time</th>
                    <th>Severity</th>
                    <th>Source Host</th>
                    <th>Source IP</th>
                    <th>Threat IP</th>
                    <th>Event Type</th>
                    <th>Details</th>
                </tr>
            </thead>
            <tbody>
                {% for alert in alerts %}
                <tr>
                    <td>{{ alert.timestamp[:19] }}</td>
                    <td><span class="badge {{ alert.severity }}">{{ alert.severity }}</span></td>
                    <td>{{ alert.src_host }}</td>
                    <td class="src-ip">{{ alert.src_ip }}</td>
                    <td class="threat-ip">{{ alert.dst_ip }}</td>
                    <td>{{ alert.event_type.replace("_", " ").upper() }}</td>
                    <td>{{ alert.alert[:60] }}...</td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
    </div>

    <div class="section">
        <h2>&#x1F5A5; Host Risk Summary</h2>
        <div class="host-grid">
            {% for host, stats in host_stats.items() %}
            <div class="host-card">
                <div class="host-name">{{ host }}</div>
                <div class="host-stat"><span>Total Events</span><span>{{ stats.total }}</span></div>
                <div class="host-stat"><span>Malicious</span><span style="color:#ff4757">{{ stats.malicious }}</span></div>
                <div class="threat-bar">
                    <div class="threat-fill" style="width: {{ [stats.malicious * 20, 100] | min }}%"></div>
                </div>
            </div>
            {% endfor %}
        </div>
    </div>

    <div class="footer">
        Guiardzen Cybersecurity Consultancy | SOC Threat Intelligence Platform | Barry Lutsai
    </div>
</body>
</html>
"""

def load_data():
    events = []
    path = "/home/barry/sme-threat-intel/simulator/traffic_logs.json"
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events

@app.route("/")
def dashboard():
    events = load_data()
    alerts = [e for e in events if e.get("alert")]
    critical = [a for a in alerts if a["severity"] == "CRITICAL"]
    high = [a for a in alerts if a["severity"] == "HIGH"]
    unique_threats = len(set(a["dst_ip"] for a in alerts))
    host_stats = {}
    for e in events:
        h = e["src_host"]
        if h not in host_stats:
            host_stats[h] = {"total": 0, "malicious": 0}
        host_stats[h]["total"] += 1
        if e.get("alert"):
            host_stats[h]["malicious"] += 1
    alerts.sort(key=lambda x: x["timestamp"], reverse=True)
    return render_template_string(DASHBOARD_HTML,
        alerts=alerts,
        critical_count=len(critical),
        high_count=len(high),
        total_events=len(events),
        unique_threats=unique_threats,
        host_stats=host_stats,
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
    )

if __name__ == "__main__":
    print("[*] Savanna Corp Threat Intelligence Dashboard")
    print("[*] Open http://localhost:5000 in your browser")
    app.run(debug=False, host="0.0.0.0", port=5000)
