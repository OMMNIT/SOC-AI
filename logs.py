from fastapi import APIRouter
from schemas import LogRequest

from alert import send_alert
from event_risk import calculate_event_risk

from log_reader import get_latest_logs
from windows_log_reader import get_security_events
from summarize_pipeline import summarize

import json
import re

router = APIRouter()


# =====================================
# Summarize Single Log
# =====================================

@router.post("/summarize")
def summarize_logs(request: LogRequest):

    output = summarize(request.log)

    try:
        parsed = json.loads(output)
        return parsed

    except Exception:
        return {
            "raw_output": output
        }


# =====================================
# Triage Windows Events
# =====================================

@router.get("/triage-windows")
def triage_windows():

    logs = get_security_events()

    return triage(
        LogRequest(log=logs)
    )


# =====================================
# Analyze Latest File Logs
# =====================================

@router.get("/analyze-logs")
def analyze_logs():

    logs = get_latest_logs()

    output = summarize(logs)

    try:

        parsed = json.loads(output)

        return {
            "logs": logs,
            "analysis": parsed
        }

    except Exception:

        return {
            "logs": logs,
            "analysis": output
        }


# =====================================
# Analyze Windows Security Events
# =====================================

@router.get("/analyze-windows")
def analyze_windows():

    logs = get_security_events()

    risk = calculate_event_risk(logs)

    # Alert on HIGH or CRITICAL events
    if risk["severity"] in ["HIGH", "CRITICAL"]:

        send_alert(
            "SOC ALERT",
            f"{risk['severity']} Severity\n"
            f"Score: {risk['risk_score']}\n"
            f"Findings: {', '.join(risk['findings'])}"
        )

    output = summarize(logs)

    try:

        parsed = json.loads(output)

        return {
            "risk": risk,
            "logs": logs,
            "analysis": parsed
        }

    except Exception:

        return {
            "risk": risk,
            "logs": logs,
            "analysis": output
        }


# =====================================
# Triage Endpoint
# =====================================

@router.post("/triage")
def triage(request: LogRequest):

    log = request.log

    severity = "LOW"
    action = "Monitor"

    ip_match = re.search(
        r"(\d+\.\d+\.\d+\.\d+)",
        log
    )

    ip = (
        ip_match.group(1)
        if ip_match
        else "Unknown"
    )

    # HIGH severity conditions

    if (
        "failed login" in log.lower()
        or "severity=high" in log.lower()
        or "eventid=4625" in log.lower()
        or "eventid=4720" in log.lower()
        or ip.startswith("8.")
    ):

        severity = "HIGH"

        action = (
            "Block IP and investigate"
        )

    # CRITICAL severity conditions

    if (
        "eventid=4728" in log.lower()
        or "eventid=4672" in log.lower()
    ):

        severity = "CRITICAL"

        action = (
            "Immediate investigation required"
        )

    incident = {

        "incident_id": "INC-001",

        "severity": severity,

        "ip": ip,

        "summary": log,

        "recommended_action": action
    }

    print("\n=== INCIDENT CREATED ===")
    print(incident)

    return incident