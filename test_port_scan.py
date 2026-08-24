from parser.network_parser import parse_network_log
from detection.port_scan import detect_port_scan


events = parse_network_log()

alerts = detect_port_scan(events)

for alert in alerts:

    print("\n🚨 PORT SCAN DETECTED")

    print(f"Source IP    : {alert['ip']}")
    print(f"Target       : {alert['target']}")
    print(f"Ports Scanned: {alert['ports_scanned']}")
    print(f"Time Window  : {alert['time_window']} seconds")