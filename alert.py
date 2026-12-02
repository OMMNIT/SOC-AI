from plyer import notification
from alert_state import LAST_ALERT

def send_alert(title, message):

    global LAST_ALERT

    current = title + message

    if current == LAST_ALERT:
        return

    LAST_ALERT = current

    notification.notify(
        title=title,
        message=message,
        timeout=10
    )