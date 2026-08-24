from flask import Flask, render_template, jsonify
import json
import os


app = Flask(__name__)


ALERT_FILE = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "alerts",
    "alerts.json"
)


def load_alerts():

    if not os.path.exists(ALERT_FILE):
        return []

    with open(ALERT_FILE, "r") as file:

        try:
            return json.load(file)

        except json.JSONDecodeError:
            return []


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
@app.route("/alert/<alert_id>")
def investigation(alert_id):

    alerts = load_alerts()

    for alert in alerts:

        if alert.get("alert_id") == alert_id:

            return render_template(
                "investigation.html",
                alert=alert
            )

    return "Alert not found", 404


if __name__ == "__main__":
    app.run(debug=True)