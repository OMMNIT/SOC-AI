from windows_log_reader import get_security_events

logs = get_security_events()

print("4624 FOUND =", "EventID=4624" in logs)
print("4625 FOUND =", "EventID=4625" in logs)
print("4672 FOUND =", "EventID=4672" in logs)
print("4728 FOUND =", "EventID=4728" in logs)