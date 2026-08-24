def calculate_risk_score(alert):

    score = 0

    alert_type = alert["type"]

    # -------------------------
    # BRUTE FORCE
    # -------------------------

    if alert_type == "BRUTE_FORCE":

        score += 25

        attempts = alert.get("attempts", 0)

        if attempts >= 5:
            score += 20

        if attempts >= 10:
            score += 15

    # -------------------------
    # BRUTE FORCE SUCCESS
    # -------------------------

    elif alert_type == "BRUTE_FORCE_SUCCESS":

        score += 40

        failed_attempts = alert.get(
            "failed_attempts",
            0
        )

        if failed_attempts >= 5:
            score += 20

        if failed_attempts >= 10:
            score += 15

    # -------------------------
    # PORT SCAN
    # -------------------------

    elif alert_type == "PORT_SCAN":

        score += 25

        ports_scanned = alert.get(
            "ports_scanned",
            0
        )

        if ports_scanned >= 5:
            score += 15

        if ports_scanned >= 10:
            score += 20

    # -------------------------
    # LIMIT SCORE
    # -------------------------

    score = min(score, 100)

    return score


def get_severity(score):

    if score >= 80:

        return "CRITICAL"

    elif score >= 60:

        return "HIGH"

    elif score >= 30:

        return "MEDIUM"

    else:

        return "LOW"
