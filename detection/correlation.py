from datetime import datetime


FAILURE_THRESHOLD = 5
CORRELATION_WINDOW = 60


def detect_brute_force_success(events):
    alerts = []

    failed_events = {}

    for event in events:

        if event["event_type"] != "LOGIN_FAILED":
            continue

        key = (event["ip"], event["username"])

        if key not in failed_events:
            failed_events[key] = []

        failed_events[key].append(event)

    for i, event in enumerate(events):

        if event["event_type"] != "LOGIN_SUCCESS":
            continue

        key = (event["ip"], event["username"])

        if key not in failed_events:
            continue

        success_time = datetime.strptime(
            event["timestamp"],
            "%Y-%m-%d %H:%M:%S"
        )

        recent_failures = []

        for failure in failed_events[key]:

            failure_time = datetime.strptime(
                failure["timestamp"],
                "%Y-%m-%d %H:%M:%S"
            )

            difference = (
                success_time - failure_time
            ).total_seconds()

            if 0 <= difference <= CORRELATION_WINDOW:
                recent_failures.append(failure)

        if len(recent_failures) >= FAILURE_THRESHOLD:

            alerts.append({
                "type": "BRUTE_FORCE_SUCCESS",
                "severity": "HIGH",
                "ip": event["ip"],
                "username": event["username"],
                "failed_attempts": len(recent_failures),
                "correlation_window": CORRELATION_WINDOW,
                "successful_login": event["timestamp"]
            })

    return alerts