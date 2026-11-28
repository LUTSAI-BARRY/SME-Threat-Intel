# SME Threat Intelligence Dashboard

A small Flask dashboard that shows suspicious network activity for a small business. It pulls botnet command-server addresses from Feodo Tracker (abuse.ch), generates simulated office network traffic, and flags any traffic that goes to a known bad address.

I built this as a learning project to practise how threat intelligence can be used in a real SOC workflow, with a focus on small and medium businesses that don't have a full security team.

## What it does

1. **Feed script** (`feeds/threat_feeds.py`) downloads a list of botnet IP addresses from Feodo Tracker and saves them to `threat_ips.json`. No API key is needed.
2. **Simulator** (`simulator/traffic_simulator.py`) creates network events for five office computers. Some events go to known bad addresses from the feed, so there's something to detect.
3. **Dashboard** (`dashboard/app.py`) compares each event with the threat list, marks matches as alerts, and shows severity, source host, and a per-host summary.

## How to run it

You need Python 3.10 or newer.

```bash
pip install -r requirements.txt
python feeds/threat_feeds.py
python simulator/traffic_simulator.py
python dashboard/app.py
```

Then open http://localhost:5000 in your browser.

On Windows Command Prompt, use backslashes instead of forward slashes, for example `python feeds\threat_feeds.py`.

## What's next

- Replace the simulated traffic with real logs, such as firewall or DNS logs.
- Add more threat feeds and track when each indicator was first seen.
- Store alerts in a database instead of re-reading the log file on every refresh.