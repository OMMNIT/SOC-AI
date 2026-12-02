from pydantic import BaseModel


# Incoming raw log
class LogRequest(BaseModel):
    log: str


# AI/SOC summary response
class SummaryResponse(BaseModel):
    summary: str
    severity: str
    root_cause: str
    recommendation: str


# Incident created by triage engine
class IncidentResponse(BaseModel):
    incident_id: str
    severity: str
    ip: str
    summary: str
    recommended_action: str