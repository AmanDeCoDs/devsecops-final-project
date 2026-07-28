import json
import requests
import os
import sys

WEBHOOK_URL = os.getenv("DISCORD_WEBHOOK_URL")

def send_to_discord(payload):
    if not WEBHOOK_URL:
        print("Error: DISCORD_WEBHOOK_URL environment variable is missing.")
        return
    response = requests.post(WEBHOOK_URL, json=payload)
    if response.status_code == 204:
        print("Successfully dispatched dynamic alert to Discord.")
    else:
        print(f"Discord API Error: {response.status_code}, {response.text}")

def analyze_and_build_telemetry():
    embeds = []
    has_secrets = False
    has_code_flaws = False
    has_outdated_deps = False

    # Scenario 1: Parse GitLeaks (Critical Secrets Exposure)
    if os.path.exists("gitleaks-report.json"):
        try:
            with open("gitleaks-report.json", "r") as f:
                leaks = json.load(f)
                if leaks:
                    has_secrets = True
                    embeds.append({
                        "title": "🔴 CRITICAL INCIDENT: Cleartext Secret Detected",
                        "description": f"**Severity:** High/Critical\n**Action Required:** Revoke key immediately and clean git history.\nFound {len(leaks)} exposed credential string(s).",
                        "color": 15158332, # Bright Red
                        "fields": [
                            {"name": "Vulnerable File", "value": f"`{leak.get('file', 'Unknown')}`", "inline": True},
                            {"name": "Rule Triggered", "value": leak.get("ruleID", "Generic Secret"), "inline": True}
                        for leak in leaks[:3]]
                    })
        except Exception as e:
            print(f"GitLeaks parse failure: {e}")

    # Scenario 2 & 3: Parse Semgrep (Code Flaws vs Outdated Dependency Packages)
    if os.path.exists("semgrep-report.json"):
        try:
            with open("semgrep-report.json", "r") as f:
                data = json.load(f)
                results = data.get("results", [])
                
                flaws = []
                dependencies = []
                
                for r in results:
                    # Differentiate between dependency bugs and code path vulnerabilities
                    path = r.get("path", "")
                    if "requirements.txt" in path or "package.json" in path:
                        dependencies.append(r)
                    else:
                        flaws.append(r)
                
                # Render Medium Risk Embed (Code flaws like debug=True)
                if flaws:
                    has_code_flaws = True
                    embeds.append({
                        "title": "🟠 MEDIUM RISK: Insecure Application Configuration",
                        "description": f"**Severity:** Medium\n**Action Required:** Refactor code patterns prior to main merge.\nDetected {len(flaws)} static code quality violation(s).",
                        "color": 15105570, # Vibrant Orange
                        "fields": [{"name": "Code Architecture Issue", "value": f"`{f.get('path')}`: {f.get('extra', {}).get('message', '')[:120]}", "inline": False} for f in flaws[:2]]
                    })
                
                # Render Low Risk Embed (Outdated library definitions)
                if dependencies:
                    has_outdated_deps = True
                    embeds.append({
                        "title": "🟡 LOW RISK: Outdated Component/SCA Alert",
                        "description": f"**Severity:** Low\n**Action Required:** Upgrade package definitions in tracking manifests.\nDetected {len(dependencies)} vulnerable third-party library assignment(s).",
                        "color": 16768000, # Warning Yellow
                        "fields": [{"name": "Dependency File", "value": f"`{d.get('path')}`: {d.get('extra', {}).get('message', '')[:120]}", "inline": False} for d in dependencies[:2]]
                    })
        except Exception as e:
            print(f"Semgrep parse failure: {e}")

    # Orchestrate payloads based on matching threat scenarios
    if embeds:
        # Determine the ultimate overarching alert banner header text
        if has_secrets:
            headline = "⚠️ **DevSecOps Gatekeeper: CRITICAL BUILD FAILURE**"
        elif has_code_flaws:
            headline = "⚡ **DevSecOps Gatekeeper: Security Compliance Violations Found**"
        else:
            headline = "ℹ️ **DevSecOps Gatekeeper: Minor Configuration Warnings**"

        payload = {
            "username": "Enterprise SecOps Bot",
            "content": headline,
            "embeds": embeds
        }
        send_to_discord(payload)
    else:
        # Scenario 4: All Clear Success Notification
        payload = {
            "username": "Enterprise SecOps Bot",
            "content": "✅ **DevSecOps Gatekeeper: Build Passed All Compliance Audits**",
            "embeds": [{
                "title": "🟢 SUCCESS: Zero Vulnerabilities Detected",
                "description": "All files clean. Code base successfully passed GitLeaks and Semgrep policy profiles. Ready for production deployment pipeline release.",
                "color": 3066993 # Success Green
            }]
        }
        send_to_discord(payload)

if __name__ == "__main__":
    analyze_and_build_telemetry()
