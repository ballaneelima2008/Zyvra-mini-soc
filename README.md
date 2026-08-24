# 🛡️ SentinelX Mini SOC

SentinelX is a Python-based Mini Security Operations Center designed to demonstrate fundamental SOC monitoring, detection, alerting and investigation workflows.

## Version 2.0

Version 2.0 extends the original detection engine with an interactive SOC dashboard and alert investigation workflow.

---

## Features

### Detection Engine

- Authentication log parsing
- Brute-force detection
- Brute-force followed by successful login correlation
- Network port-scan detection
- Risk scoring
- Severity classification

### SOC Dashboard

- Total alert statistics
- Critical / High / Medium / Low statistics
- Open / Investigating / Resolved statistics
- Alert search
- Severity filtering
- Alert-type filtering
- Status filtering
- Risk-based sorting
- Automatic dashboard refresh

### Investigation

Each alert can be investigated individually.

The investigation page provides:

- Alert ID
- Alert type
- Severity
- Risk score
- Source IP
- Username
- Detection evidence
- IP intelligence
- Alert status management
- Analyst notes
- Analyst assessment

---

## Architecture

```text
Security Logs
     |
     v
+------------+
|   Parser   |
+------------+
     |
     v
+------------+
| Detection  |
|   Engine   |
+------------+
     |
     v
+------------+
| Risk Score |
+------------+
     |
     v
+------------+
|   Alerts   |
|   JSON DB  |
+------------+
     |
     v
+----------------+
| Flask SOC      |
| Dashboard      |
+----------------+
     |
     +--------------------+
     |                    |
     v                    v
 Dashboard          Investigation
     |                    |
 Search/Filter       Evidence
 Sort                IP Intelligence
 Statistics          Analyst Notes
                     Status
