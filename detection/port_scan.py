from datetime import datetime

from config.config_loader import load_config


def detect_port_scan(events):

    config = load_config()

    port_threshold = config["port_scan"]["port_threshold"]

    time_window = config["port_scan"]["time_window"]

    trusted_scanners = set(
        config["trusted_scanners"]
    )

    alerts = []

    connections = {}

    for event in events:

        if event["event_type"] != "CONNECTION_ATTEMPT":
            continue

        key = (
            event["src_ip"],
            event["dst_ip"]
        )

        if key not in connections:

            connections[key] = []

        connections[key].append(event)

    for key, attempts in connections.items():

        src_ip, dst_ip = key

        # Ignore authorized scanners
        if src_ip in trusted_scanners:
            continue

        if len(attempts) < port_threshold:
            continue

        first_time = datetime.strptime(
            attempts[0]["timestamp"],
            "%Y-%m-%d %H:%M:%S"
        )

        last_time = datetime.strptime(
            attempts[-1]["timestamp"],
            "%Y-%m-%d %H:%M:%S"
        )

        elapsed = (
            last_time - first_time
        ).total_seconds()

        unique_ports = set()

        for attempt in attempts:

            unique_ports.add(
                attempt["port"]
            )

        if (
            len(unique_ports) >= port_threshold
            and elapsed <= time_window
        ):

            alerts.append({

                "type": "PORT_SCAN",

                "ip": src_ip,

                "target": dst_ip,

                "ports_scanned":
                    len(unique_ports),

                "time_window":
                    elapsed

            })

    return alerts