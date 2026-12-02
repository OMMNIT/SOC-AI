# event_risk.py

EVENT_RISK = {

    4624: {
        "severity": "LOW",
        "score": 5,
        "description": "Successful Login"
    },

    4625: {
        "severity": "HIGH",
        "score": 40,
        "description": "Failed Login"
    },

    4672: {
        "severity": "MEDIUM",
        "score": 30,
        "description": "Admin Privileges Assigned"
    },

    4688: {
        "severity": "MEDIUM",
        "score": 20,
        "description": "Process Created"
    },

    4720: {
        "severity": "HIGH",
        "score": 50,
        "description": "User Account Created"
    },

    4728: {
        "severity": "CRITICAL",
        "score": 80,
        "description": "Added To Admin Group"
    },

    4799: {
        "severity": "MEDIUM",
        "score": 25,
        "description": "Group Enumeration"
    },

    5061: {
        "severity": "LOW",
        "score": 10,
        "description": "Cryptographic Operation"
    },

    5379: {
        "severity": "MEDIUM",
        "score": 25,
        "description": "Credential Manager Access"
    },

    4732: {
    "severity": "HIGH",
    "score": 60,
    "description": "Added To Local Administrators Group"
},

    4726: {
    "severity": "HIGH",
    "score": 50,
    "description": "User Account Deleted"
},

    7045: {
    "severity": "CRITICAL",
    "score": 80,
    "description": "Service Installed"
}

}



def calculate_event_risk(logs):

    score = 0
    findings = []

    for event_id, details in EVENT_RISK.items():

        if f"EventID={event_id}" in logs:

            score += details["score"]

            findings.append(
                details["description"]
            )

    # Threat Correlation Rules

    failed_logins = logs.count("EventID=4625")

    if failed_logins >= 5:

        score += 50

        findings.append(
            "Possible Brute Force Attack"
        )

    if (
        "EventID=4672" in logs and
        "EventID=4728" in logs
    ):

        score += 80

        findings.append(
            "Possible Privilege Escalation"
        )

    if (
        "EventID=5379" in logs and
        "EventID=4688" in logs
    ):

        score += 60

        findings.append(
            "Possible Credential Dumping"
        )

    # Final Severity

    if score >= 150:
        overall = "CRITICAL"

    elif score >= 80:
        overall = "HIGH"

    elif score >= 30:
        overall = "MEDIUM"

    else:
        overall = "LOW"

    return {
        "risk_score": score,
        "severity": overall,
        "findings": findings
    }