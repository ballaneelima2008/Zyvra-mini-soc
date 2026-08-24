from datetime import datetime


THRESHOLD = 5
TIME_WINDOW = 60


def detect_brute_force(events):
    alerts = []

    failed_events = {}

    for event in events:

        if event["event_type"] != "LOGIN_FAILED":
            continue

        key = (event["ip"], event["username"])

        if key not in failed_events:
            failed_events[key] = []

        failed_events[key].append(event)

    for key, attempts in failed_events.items():

        if len(attempts) < THRESHOLD:
            continue

        first_time = datetime.strptime(
            attempts[0]["timestamp"],
            "%Y-%m-%d %H:%M:%S"
        )

        last_time = datetime.strptime(
            attempts[-1]["timestamp"],
            "%Y-%m-%d %H:%M:%S"
        )

        elapsed = (last_time - first_time).total_seconds()

        if elapsed <= TIME_WINDOW:

            ip, username = key

            alerts.append({
                "type": "BRUTE_FORCE",
                "severity": "MEDIUM",
                "ip": ip,
                "username": username,
                "attempts": len(attempts),
                "time_window": elapsed
            })

    return alerts