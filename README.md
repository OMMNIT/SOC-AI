# SOC Automation Project

## Overview

SOC Automation Project is a Python-based Security Operations Center (SOC) monitoring tool that continuously monitors Windows Security Event Logs, detects suspicious activities, generates alerts, and provides real-time security notifications.

The project is designed to simulate core SOC functionalities such as:

* Failed Login Detection
* Brute Force Attack Detection
* Privilege Escalation Detection
* Privileged Group Membership Monitoring
* Real-Time Alerting
* Risk-Based Security Monitoring

---

## Features

### Failed Login Detection (Event ID 4625)

Monitors Windows Security Logs for failed authentication attempts.

Example:

Failed Login Count = 1

Failed Login Count = 2

Failed Login Count = 3

HIGH ALERT -> Possible Brute Force Attack

---

### Brute Force Attack Detection

Triggers an alert when:

* 3 or more failed login attempts
* Within 60 seconds

Example Alert:

SOC ALERT

Possible Brute Force Attack

Failed Logins: 3

---

### Admin Privileges Assigned (Event ID 4672)

Detects when special administrative privileges are assigned to a user account.

Example Alert:

SOC ALERT

Admin Privileges Assigned

EventID=4672

---

### Privileged Group Membership Changes (Event ID 4728)

Detects when a user is added to a privileged group.

Example Alert:

SOC ALERT

User Added To Privileged Group

EventID=4728

---

### Windows Desktop Notifications

Uses:

* plyer

to generate native Windows toast notifications for security alerts.

---

## Project Structure

soc-ai/

├── monitor.py

├── alert.py

├── alert_state.py

├── log_reader.py

├── windows_log_reader.py

├── event_risk.py

├── triage_service.py

├── summarize_pipeline.py

├── ollama_service.py

├── schemas.py

├── config.py

├── logs.py

├── requirements.txt

├── Dockerfile

└── README.md

---

## Detection Logic

### Event IDs Monitored

| Event ID | Description                           |
| -------- | ------------------------------------- |
| 4624     | Successful Login                      |
| 4625     | Failed Login                          |
| 4672     | Admin Privileges Assigned             |
| 4728     | User Added To Privileged Group        |
| 4688     | Process Creation (Future Enhancement) |

---

## Installation

### Clone Repository

git clone https://github.com/yourusername/soc-ai.git

cd soc-ai

### Create Virtual Environment

python -m venv venv

### Activate Environment

Windows:

venv\Scripts\activate

### Install Dependencies

pip install -r requirements.txt

---

## Running the Monitor

python monitor.py

Expected Output:

SOC Monitor Started...

NEW EVENT -> RecordID=1273420 EventID=4625

Failed Login Count = 1

---

## Testing

### Failed Login Detection

Enter an incorrect Windows password multiple times.

Verify:

Get-WinEvent -FilterHashtable @{
LogName='Security'
ID=4625
} -MaxEvents 10

---

### Admin Privilege Detection

Open:

Run as Administrator

Examples:

* Command Prompt
* PowerShell
* Windows Terminal

Verify:

Get-WinEvent -FilterHashtable @{
LogName='Security'
ID=4672
} -MaxEvents 10

---

### Privileged Group Monitoring

Add a user to a privileged group and verify:

Get-WinEvent -FilterHashtable @{
LogName='Security'
ID=4728
} -MaxEvents 10

---

## Future Enhancements

### Phase 2 – Endpoint Detection

* Event ID 4688 Process Creation
* PowerShell Detection
* CMD Detection
* WMIC Detection
* Certutil Detection
* Rundll32 Detection

### Phase 3 – Risk Scoring Engine

Example:

Failed Login = +20

Admin Privilege = +40

PowerShell = +30

Certutil = +50

Severity Calculation:

0-40     → LOW

41-80    → MEDIUM

81-120   → HIGH

120+     → CRITICAL

### Phase 4 – SOC Dashboard

* FastAPI Backend
* React Frontend
* Live Alert Feed
* Alert History
* Incident Timeline

### Phase 5 – AI SOC Analyst

Integrate Ollama for:

* Alert Summarization
* Incident Triage
* Investigation Recommendations
* Risk Explanation

Example:

Alert:
Possible Brute Force Attack

AI Summary:
Three failed login attempts detected within sixty seconds.
Risk Level: High
Recommended Action: Verify account ownership and review authentication logs.

---

## Technologies Used

* Python
* PowerShell
* Windows Event Logs
* Plyer
* FastAPI (Planned)
* React (Planned)
* Ollama (Planned)
* Docker

---

## Author

**SHRI OMM DAS**


Cyber Security | Computer Vision | AI Applications

---

## License

This project is intended for educational, research, and SOC automation learning purposes.
