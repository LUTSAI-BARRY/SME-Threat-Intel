import json
import os

import requests

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"

# Save the output in the same folder as this file
folder = os.path.dirname(os.path.abspath(__file__))
output_file = os.path.join(folder, "threat_ips.json")


def download_feodo_ips():
    # Ask Feodo Tracker for its list of botnet command servers
    print("Downloading botnet list from Feodo Tracker...")
    response = requests.get(FEODO_URL, timeout=15)
    response.raise_for_status()
    records = response.json()

    # Keep the first 50 so the list stays easy to work with
    ips = []
    for record in records[:50]:
        ips.append({
            "ip": record["ip_address"],
            "malware": record.get("malware", "Botnet C2"),
            "source": "Feodo Tracker",
        })
    return ips


def main():
    try:
        ips = download_feodo_ips()
    except requests.RequestException as error:
        print("Could not download the list. Check your internet connection.")
        print("Details:", error)
        return

    with open(output_file, "w") as f:
        json.dump(ips, f, indent=2)

    print(f"Saved {len(ips)} IPs to threat_ips.json")


if __name__ == "__main__":
    main()