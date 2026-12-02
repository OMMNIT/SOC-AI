from windows_log_reader import get_security_events
from event_risk import calculate_event_risk

logs = get_security_events()

print("========== LOGS ==========")
print(logs)

print("\n========== RISK ==========")
print(calculate_event_risk(logs))