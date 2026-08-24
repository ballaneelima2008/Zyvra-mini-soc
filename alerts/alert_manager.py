import json
import os
from datetime import datetime


ALERT_FILE = "alerts/alerts.json"


def generate_alert_id(existing_alerts):
    return f"SX-{len(existing_alerts) + 1:04d}"


def is_duplicate(alert, existing_alerts):

    for existing in existing_alerts:

        same_type = (
            existing.get("type") == alert.get("type")
        )

        same_ip = (
            existing.get("ip") == alert.get("ip")
        )

        same_user = (
            existing.get("username") == alert.get("username")
        )

        if same_type and same_ip and same_user:
            return True

    return False


def save_alerts(alerts):

    os.makedirs("alerts", exist_ok=True)

    # Load existing alerts
    if os.path.exists(ALERT_FILE):

        with open(ALERT_FILE, "r") as file:

            try:
                existing_alerts = json.load(file)

            except json.JSONDecodeError:
                existing_alerts = []

    else:

        existing_alerts = []

    new_alerts = []

    # Check every new alert
    for alert in alerts:

        if is_duplicate(alert, existing_alerts):
            continue

        alert["alert_id"] = generate_alert_id(
            existing_alerts
        )

        alert["created_at"] = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        existing_alerts.append(alert)

        new_alerts.append(alert)

    # Save only if there are new alerts
    if new_alerts:

        with open(ALERT_FILE, "w") as file:

            json.dump(
                existing_alerts,
                file,
                indent=4
            )

    return new_alerts