import win32evtlog


def get_security_events():

    server = "localhost"
    log_type = "Security"

    hand = win32evtlog.OpenEventLog(
        server,
        log_type
    )

    flags = (
        win32evtlog.EVENTLOG_BACKWARDS_READ
        |
        win32evtlog.EVENTLOG_SEQUENTIAL_READ
    )

    logs = []

    total_events = 0

    while total_events < 500:

        events = win32evtlog.ReadEventLog(
            hand,
            flags,
            0
        )

        if not events:
            break

        for event in events:

            event_id = event.EventID & 0xFFFF

            log = (
                f"RecordID={event.RecordNumber} "
                f"EventID={event_id} "
                f"Source={event.SourceName}"
            )

            if event.StringInserts:

                log += (
                    " Details="
                    + " | ".join(event.StringInserts[:5])
                )

            logs.append(log)

            total_events += 1

            if total_events >= 500:
                break

    return "\n".join(logs)