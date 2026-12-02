from flask import Flask, request, jsonify
import re

app = Flask(__name__)

@app.route("/triage", methods=["POST"])
def triage():

    data = request.json

    log = data.get("log", "")

    severity = "LOW"
    action = "Monitor"

    ip_match = re.search(
        r'(\d+\.\d+\.\d+\.\d+)',
        log
    )

    ip = ip_match.group(1) if ip_match else "Unknown"

    if (
        "failed login" in log.lower()
        or ip.startswith("8.")
    ):
        severity = "HIGH"
        action = "Block IP and investigate"

    incident = {
        "incident_id": "INC-001",
        "severity": severity,
        "ip": ip,
        "summary": log,
        "recommended_action": action
    }

    print("\n=== INCIDENT CREATED ===")
    print(incident)

    return jsonify(incident)


if __name__ == "__main__":
    app.run(port=8000)