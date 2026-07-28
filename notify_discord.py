import json
import requests
import os
import sys

WEBHOOK_URL = os.getenv("DISCORD_WEBHOOK_URL")

def send_discord_message(payload):
    if not WEBHOOK_URL:
        print("Error: DISCORD_WEBHOOK_URL environment variable is missing.")
        return
    response = requests.post(WEBHOOK_URL, json=payload)
    if response.status_code == 204:
        print("Successfully sent message to Discord.")
    else:
        print(f"Failed to send message: {response.status_code}, {response.text}")

def parse_results():
    embeds = []

    # 1. Parse GitLeaks Secrets Report
    if os.path.exists("gitleaks-report.json"):
        try:
            with open("gitleaks-report.json", "r") as f:
                leaks = json.load(f)
                if leaks:
                    embeds.append({
                        "title": "🚨 Secrets Found by GitLeaks",
                        "description": f"Detected {len(leaks)} potential credential/token leak(s) in the codebase.",
                        "color": 15158332, # Red Color
                        "fields": [{"name": "File Location", "value": f"`{leak.get('file', 'Unknown')}`", "inline": True} for leak in leaks[:5]]
                    })
        except Exception as e:
            print(f"Error parsing GitLeaks json: {e}")

    # 2. Parse Semgrep Code Vulnerabilities Report
    if os.path.exists("semgrep-report.json"):
        try:
            with open("semgrep-report.json", "r") as f:
                data = json.load(f)
                results = data.get("results", [])
                if results:
                    embeds.append({
                        "title": "🛡️ Vulnerabilities Found by Semgrep",
                        "description": f"Detected {len(results)} application source code security issue(s).",
                        "color": 15105570, # Orange Color
                        "fields": [{"name": "Issue", "value": r.get("extra", {}).get("message", "No message details available")[:250], "inline": False} for r in results[:3]]
                    })
        except Exception as e:
            print(f"Error parsing Semgrep json: {e}")

    # 3. Compile and Dispatch Message
    if embeds:
        payload = {
            "username": "CI/CD Security Bot",
            "content": "⚠️ **Security Scan Alert: Critical Flaws Found in Build Workflow**",
            "embeds": embeds
        }
        send_discord_message(payload)
    else:
        print("No vulnerabilities found. Skipping notification dispatch.")

if __name__ == "__main__":
    parse_results()
