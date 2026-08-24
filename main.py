from parser.auth_parser import parse_log_file
from parser.network_parser import parse_network_log

from detection.brute_force import detect_brute_force
from detection.correlation import detect_brute_force_success
from detection.port_scan import detect_port_scan

from engine.risk_score import calculate_risk_score, get_severity

from alerts.alert_manager import save_alerts


def main():

    print("=" * 60)
    print("              SENTINELX MINI SOC")
    print("=" * 60)

    # -------------------------
    # AUTHENTICATION LOG PARSING
    # -------------------------

    print("\n[1] Reading authentication logs...")

    auth_events = parse_log_file()

    print(f"[+] Parsed {len(auth_events)} authentication events")

    # -------------------------
    # NETWORK LOG PARSING
    # -------------------------

    print("\n[2] Reading network logs...")

    network_events = parse_network_log()

    print(f"[+] Parsed {len(network_events)} network events")

    # -------------------------
    # AUTHENTICATION DETECTION
    # -------------------------

    print("\n[3] Running authentication detection...")

    brute_force_alerts = detect_brute_force(
        auth_events
    )

    correlation_alerts = detect_brute_force_success(
        auth_events
    )

    # -------------------------
    # NETWORK DETECTION
    # -------------------------

    print("[4] Running network detection...")

    port_scan_alerts = detect_port_scan(
        network_events
    )

    # -------------------------
    # COMBINE ALERTS
    # -------------------------

    alerts = (
        brute_force_alerts
        + correlation_alerts
        + port_scan_alerts
    )

    # -------------------------
    # RISK SCORING
    # -------------------------

    print("[5] Calculating risk scores...")

    for alert in alerts:

        score = calculate_risk_score(alert)

        alert["risk_score"] = score
        alert["severity"] = get_severity(score)

    # -------------------------
    # SAVE ALERTS
    # -------------------------

    if alerts:

        new_alerts = save_alerts(alerts)

    else:

        new_alerts = []

    # -------------------------
    # DISPLAY RESULTS
    # -------------------------

    print("\n" + "=" * 60)

    if not alerts:

        print("No suspicious activity detected.")

    else:

        print(f"🚨 {len(alerts)} ALERT(S) DETECTED")
        print(f"[+] {len(new_alerts)} NEW ALERT(S) SAVED")

        for alert in alerts:

            print("\n" + "-" * 60)

            print(
                f"Alert ID   : "
                f"{alert.get('alert_id', 'Already stored')}"
            )

            print(
                f"Alert Type : "
                f"{alert['type']}"
            )

            print(
                f"Severity   : "
                f"{alert['severity']}"
            )

            print(
                f"Risk Score : "
                f"{alert['risk_score']}"
            )

            print(
                f"Source IP  : "
                f"{alert['ip']}"
            )

            if "username" in alert:

                print(
                    f"Username   : "
                    f"{alert['username']}"
                )

            if alert["type"] == "BRUTE_FORCE":

                print(
                    f"Attempts   : "
                    f"{alert['attempts']}"
                )

                print(
                    f"Time Window: "
                    f"{alert['time_window']} seconds"
                )

            elif alert["type"] == "BRUTE_FORCE_SUCCESS":

                print(
                    f"Failed Attempts: "
                    f"{alert['failed_attempts']}"
                )

                print(
                    f"Successful Login: "
                    f"{alert['successful_login']}"
                )

            elif alert["type"] == "PORT_SCAN":

                print(
                    f"Target       : "
                    f"{alert['target']}"
                )

                print(
                    f"Ports Scanned: "
                    f"{alert['ports_scanned']}"
                )

                print(
                    f"Time Window  : "
                    f"{alert['time_window']} seconds"
                )

            print("-" * 60)


if __name__ == "__main__":
    main()