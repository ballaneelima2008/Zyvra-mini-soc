import re


LOG_FILE = "logs/network.log"


def parse_network_line(line):

    src_match = re.search(
        r"src=(\d+\.\d+\.\d+\.\d+)",
        line
    )

    dst_match = re.search(
        r"dst=(\d+\.\d+\.\d+\.\d+)",
        line
    )

    port_match = re.search(
        r"port=(\d+)",
        line
    )

    if src_match and dst_match and port_match:

        return {
            "timestamp": line[:19],
            "event_type": "CONNECTION_ATTEMPT",
            "src_ip": src_match.group(1),
            "dst_ip": dst_match.group(1),
            "port": int(port_match.group(1))
        }

    return None


def parse_network_log():

    events = []

    with open(LOG_FILE, "r") as file:

        for line in file:

            event = parse_network_line(
                line.strip()
            )

            if event:
                events.append(event)

    return events


if __name__ == "__main__":

    events = parse_network_log()

    for event in events:
        print(event)