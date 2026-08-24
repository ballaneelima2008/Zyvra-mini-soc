import unittest

from detection.brute_force import detect_brute_force
from detection.correlation import detect_brute_force_success
from engine.risk_score import calculate_risk_score, get_severity


class TestBruteForceDetection(unittest.TestCase):

    def test_brute_force_detected(self):

        events = [
            {
                "timestamp": "2026-08-22 10:00:01",
                "event_type": "LOGIN_FAILED",
                "username": "admin",
                "ip": "10.0.0.15"
            },
            {
                "timestamp": "2026-08-22 10:00:03",
                "event_type": "LOGIN_FAILED",
                "username": "admin",
                "ip": "10.0.0.15"
            },
            {
                "timestamp": "2026-08-22 10:00:05",
                "event_type": "LOGIN_FAILED",
                "username": "admin",
                "ip": "10.0.0.15"
            },
            {
                "timestamp": "2026-08-22 10:00:07",
                "event_type": "LOGIN_FAILED",
                "username": "admin",
                "ip": "10.0.0.15"
            },
            {
                "timestamp": "2026-08-22 10:00:09",
                "event_type": "LOGIN_FAILED",
                "username": "admin",
                "ip": "10.0.0.15"
            }
        ]

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "BRUTE_FORCE")
        self.assertEqual(alerts[0]["attempts"], 5)


    def test_no_brute_force(self):

        events = [
            {
                "timestamp": "2026-08-22 10:00:01",
                "event_type": "LOGIN_FAILED",
                "username": "alice",
                "ip": "192.168.1.20"
            },
            {
                "timestamp": "2026-08-22 10:00:30",
                "event_type": "LOGIN_FAILED",
                "username": "alice",
                "ip": "192.168.1.20"
            }
        ]

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 0)


class TestCorrelationDetection(unittest.TestCase):

    def test_brute_force_followed_by_success(self):

        events = [
            {
                "timestamp": "2026-08-22 10:00:01",
                "event_type": "LOGIN_FAILED",
                "username": "admin",
                "ip": "10.0.0.15"
            },
            {
                "timestamp": "2026-08-22 10:00:03",
                "event_type": "LOGIN_FAILED",
                "username": "admin",
                "ip": "10.0.0.15"
            },
            {
                "timestamp": "2026-08-22 10:00:05",
                "event_type": "LOGIN_FAILED",
                "username": "admin",
                "ip": "10.0.0.15"
            },
            {
                "timestamp": "2026-08-22 10:00:07",
                "event_type": "LOGIN_FAILED",
                "username": "admin",
                "ip": "10.0.0.15"
            },
            {
                "timestamp": "2026-08-22 10:00:09",
                "event_type": "LOGIN_FAILED",
                "username": "admin",
                "ip": "10.0.0.15"
            },
            {
                "timestamp": "2026-08-22 10:00:11",
                "event_type": "LOGIN_SUCCESS",
                "username": "admin",
                "ip": "10.0.0.15"
            }
        ]

        alerts = detect_brute_force_success(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["type"],
            "BRUTE_FORCE_SUCCESS"
        )


class TestRiskScoring(unittest.TestCase):

    def test_brute_force_score(self):

        alert = {
            "type": "BRUTE_FORCE",
            "attempts": 5
        }

        score = calculate_risk_score(alert)

        self.assertEqual(score, 45)


    def test_high_risk_score(self):

        alert = {
            "type": "BRUTE_FORCE_SUCCESS",
            "failed_attempts": 5
        }

        score = calculate_risk_score(alert)

        self.assertEqual(score, 60)


    def test_severity(self):

        self.assertEqual(get_severity(20), "LOW")
        self.assertEqual(get_severity(40), "MEDIUM")
        self.assertEqual(get_severity(70), "HIGH")
        self.assertEqual(get_severity(90), "CRITICAL")


if __name__ == "__main__":
    unittest.main()