import time
import subprocess

from alert import send_alert
from telemetry import tracer

BRUTE_FORCE_THRESHOLD = 3
BRUTE_FORCE_WINDOW = 60

failed_login_count = 0
last_failed_time = 0


def get_latest_record():

    cmd = [
        "powershell",
        "-Command",
        """
        Get-WinEvent -LogName Security -MaxEvents 1 |
        Select-Object -ExpandProperty RecordId
        """
    ]

    result = subprocess.check_output(
        cmd,
        text=True,
        encoding="utf-8",
        errors="ignore"
    )

    return int(result.strip())


def get_events():

    cmd = [
        "powershell",
        "-Command",
        """
        Get-WinEvent -LogName Security -MaxEvents 100 |
        Select-Object RecordId, Id |
        ConvertTo-Csv -NoTypeInformation
        """
    ]

    result = subprocess.check_output(
        cmd,
        text=True,
        encoding="utf-8",
        errors="ignore"
    )

    return result


last_record = get_latest_record()

print("\nSOC Monitor Started...")
print(f"Starting from RecordID={last_record}\n")


while True:

    try:

        csv_data = get_events()

        lines = csv_data.splitlines()

        new_events = []

        # =====================================
        # Collect all NEW events first
        # =====================================

        for line in lines[1:]:

            try:

                parts = line.replace('"', '').split(',')

                if len(parts) < 2:
                    continue

                record_id = int(parts[0])
                event_id = parts[1]

                if record_id > last_record:

                    new_events.append(
                        (record_id, event_id)
                    )

            except Exception:
                pass

        # =====================================
        # Process oldest -> newest
        # =====================================

        new_events.sort(
            key=lambda x: x[0]
        )

        for record_id, event_id in new_events:

            print(
                f"NEW EVENT -> "
                f"RecordID={record_id} "
                f"EventID={event_id}"
            )

            # =====================================
            # FAILED LOGIN
            # =====================================

            if event_id == "4625":

                with tracer.start_as_current_span(
                    "failed-login"
                ) as span:

                    span.set_attribute(
                        "event.id",
                        4625
                    )

                    span.set_attribute(
                        "event.type",
                        "failed_login"
                    )

                    span.set_attribute(
                        "record.id",
                        record_id
                    )

                    current_time = time.time()

                    if (
                        current_time - last_failed_time
                        > BRUTE_FORCE_WINDOW
                    ):
                        failed_login_count = 0

                    failed_login_count += 1
                    last_failed_time = current_time

                    span.set_attribute(
                        "failed.login.count",
                        failed_login_count
                    )

                    print(
                        f"Failed Login Count = "
                        f"{failed_login_count}"
                    )

                    if (
                        failed_login_count
                        >= BRUTE_FORCE_THRESHOLD
                    ):

                        with tracer.start_as_current_span(
                            "brute-force-detection"
                        ) as brute_span:

                            brute_span.set_attribute(
                                "severity",
                                "HIGH"
                            )

                            brute_span.set_attribute(
                                "failed.logins",
                                failed_login_count
                            )

                            brute_span.set_attribute(
                                "record.id",
                                record_id
                            )

                        print(
                            "\nHIGH ALERT -> "
                            "Possible Brute Force Attack"
                        )

                        send_alert(
                            "SOC ALERT",
                            f"Possible Brute Force Attack\n"
                            f"Failed Logins: "
                            f"{failed_login_count}"
                        )

                        failed_login_count = 0

            # =====================================
            # SUCCESSFUL LOGIN
            # =====================================

            elif event_id == "4624":

                with tracer.start_as_current_span(
                    "successful-login"
                ) as span:

                    span.set_attribute(
                        "event.id",
                        4624
                    )

                    span.set_attribute(
                        "event.type",
                        "successful_login"
                    )

                    span.set_attribute(
                        "record.id",
                        record_id
                    )

                print(
                    "Successful Login Detected"
                )

            # =====================================
            # ADMIN PRIVILEGES ASSIGNED
            # =====================================

            elif event_id == "4672":

                with tracer.start_as_current_span(
                    "admin-privilege-assigned"
                ) as span:

                    span.set_attribute(
                        "event.id",
                        4672
                    )

                    span.set_attribute(
                        "severity",
                        "HIGH"
                    )

                    span.set_attribute(
                        "record.id",
                        record_id
                    )

                print(
                    "\nHIGH ALERT -> "
                    "Admin Privileges Assigned"
                )

                send_alert(
                    "SOC ALERT",
                    "Admin Privileges Assigned\n"
                    "EventID=4672"
                )

            # =====================================
            # USER ADDED TO PRIVILEGED GROUP
            # =====================================

            elif event_id == "4728":

                with tracer.start_as_current_span(
                    "privileged-group-change"
                ) as span:

                    span.set_attribute(
                        "event.id",
                        4728
                    )

                    span.set_attribute(
                        "severity",
                        "CRITICAL"
                    )

                    span.set_attribute(
                        "record.id",
                        record_id
                    )

                print(
                    "\nCRITICAL ALERT -> "
                    "User Added To "
                    "Privileged Group"
                )

                send_alert(
                    "SOC ALERT",
                    "User Added To "
                    "Privileged Group\n"
                    "EventID=4728"
                )

        # =====================================
        # Update checkpoint
        # =====================================

        if new_events:

            last_record = max(
                record_id
                for record_id, _
                in new_events
            )

        time.sleep(3)

    except KeyboardInterrupt:

        print(
            "\nMonitor Stopped"
        )

        break

    except Exception as e:

        print(
            "\nMonitor Error:",
            e
        )

        time.sleep(3)