import re

LOG_FILE = "logs/auth.log"


def parse_log_line(line):
    ip_match = re.search(r"ip=(\d+\.\d+\.\d+\.\d+)", line)
    user_match = re.search(r"user=(\w+)", line)

    if "Login failed" in line:
        event_type = "LOGIN_FAILED"

    elif "Login successful" in line:
        event_type = "LOGIN_SUCCESS"

    else:
        event_type = "UNKNOWN"

    if ip_match and user_match:
        return {
            "timestamp": line[:19],
            "event_type": event_type,
            "username": user_match.group(1),
            "ip": ip_match.group(1)
        }

    return None


def parse_log_file():
    events = []

    with open(LOG_FILE, "r") as file:
        for line in file:
            event = parse_log_line(line.strip())

            if event:
                events.append(event)

    return events


if __name__ == "__main__":
    events = parse_log_file()

    for event in events:
        print(event)
