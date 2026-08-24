from flask import Flask, render_template, jsonify

from parser.auth_parser import parse_log_file

import json
import os
import ipaddress



app = Flask(__name__)


# ==========================================
# ALERT FILE
# ==========================================

ALERT_FILE = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "alerts",
    "alerts.json"
)


# ==========================================
# LOAD ALERTS
# ==========================================

def load_alerts():

    if not os.path.exists(ALERT_FILE):
        return []

    with open(ALERT_FILE, "r") as file:

        try:
            return json.load(file)

        except json.JSONDecodeError:
            return []


# ==========================================
# FIND RELATED LOG EVENTS
# ==========================================

def find_related_events(alert):

    events = parse_log_file()

    related_events = []

    alert_ip = alert.get("ip")
    alert_username = alert.get("username")

    for event in events:

        event_ip = event.get("ip")
        event_username = event.get("username")

        # IP must match
        if event_ip != alert_ip:
            continue

        # Username must match when available
        if (
            alert_username
            and event_username != alert_username
        ):
            continue

        related_events.append(event)

    return related_events


# ==========================================
# DASHBOARD
# ==========================================

@app.route("/")
def dashboard():

    alerts = load_alerts()

    critical = sum(
        1 for alert in alerts
        if alert.get("severity") == "CRITICAL"
    )

    high = sum(
        1 for alert in alerts
        if alert.get("severity") == "HIGH"
    )

    medium = sum(
        1 for alert in alerts
        if alert.get("severity") == "MEDIUM"
    )

    low = sum(
        1 for alert in alerts
        if alert.get("severity") == "LOW"
    )

    return render_template(
        "index.html",
        alerts=alerts,
        total=len(alerts),
        critical=critical,
        high=high,
        medium=medium,
        low=low
    )


# ==========================================
# ALERT API
# ==========================================

@app.route("/api/alerts")
def api_alerts():

    alerts = load_alerts()

    statistics = {

        "total": len(alerts),

        "critical": sum(
            1 for alert in alerts
            if alert.get("severity") == "CRITICAL"
        ),

        "high": sum(
            1 for alert in alerts
            if alert.get("severity") == "HIGH"
        ),

        "medium": sum(
            1 for alert in alerts
            if alert.get("severity") == "MEDIUM"
        ),

        "low": sum(
            1 for alert in alerts
            if alert.get("severity") == "LOW"
        )
    }

    return jsonify({

        "statistics": statistics,

        "alerts": alerts

    })


# ==========================================
# ALERT INVESTIGATION
# ==========================================

@app.route("/alert/<alert_id>")
def investigation(alert_id):

    alerts = load_alerts()

    selected_alert = None

    # Find requested alert
    for alert in alerts:

        if alert.get("alert_id") == alert_id:

            selected_alert = alert

            break


    # Alert does not exist
    if selected_alert is None:

        return "Alert not found", 404


    # ======================================
    # CORRELATE RAW LOG EVENTS
    # ======================================

    related_events = find_related_events(
        selected_alert
    )


    # ======================================
    # BUILD TIMELINE
    # ======================================

    timeline = []


    for event in related_events:

        event_type = event.get(
            "event_type",
            "UNKNOWN"
        )


        if event_type == "LOGIN_SUCCESS":

            status = "SUCCESS"

        elif event_type == "LOGIN_FAILED":

            status = "FAILED"

        else:

            status = "SUSPICIOUS"


        timeline.append({

            "time": event.get(
                "timestamp",
                "Unknown"
            ),

            "event": event_type,

            "status": status

        })


    # ======================================
    # SEND DATA TO HTML
    # ======================================

    return render_template(

        "investigation.html",

        alert=selected_alert,

        timeline=timeline,

        related_events=related_events

    )
# ==========================================
# IP INTELLIGENCE
# ==========================================

def get_ip_intelligence(ip):

    if not ip:
        return {
            "ip": "Unknown",
            "type": "UNKNOWN",
            "scope": "Unknown",
            "description": "No IP address available."
        }

    try:

        address = ipaddress.ip_address(ip)

        if address.is_private:

            return {
                "ip": ip,
                "type": "PRIVATE",
                "scope": "INTERNAL",
                "description":
                    "This is a private IP address commonly used "
                    "inside internal networks."
            }

        else:

            return {
                "ip": ip,
                "type": "PUBLIC",
                "scope": "EXTERNAL",
                "description":
                    "This is a public IP address and may represent "
                    "an external network source."
            }

    except ValueError:

        return {
            "ip": ip,
            "type": "INVALID",
            "scope": "UNKNOWN",
            "description":
                "The supplied value is not a valid IP address."
        }


# ==========================================
# START APPLICATION
# ==========================================

if __name__ == "__main__":

    app.run(debug=True)