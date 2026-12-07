# F006 — Firewall and SIEM Correlation

**Status:** Validated in the lab using historical replay (7 December 2026).

## Objective

Correlate FortiGate traffic logs with Windows Sysmon events in Wazuh to identify the process responsible for a suspicious network connection and add investigation context to the alert.

## Detection logic

Wazuh rule `100230` (Level 8) matches forwarded TCP traffic from the internal network (port3) to the attack zone (port2), with action `accept` or `close` and duration of at least 900 seconds (15 minutes).

A long-lived connection is an investigation lead, not proof of malicious activity.

## Correlation method

1. Estimate the connection start: **firewall event time − session duration**.
2. Find Sysmon Event ID 3 (network connection) within ±120 seconds of the estimated start. Match source IP, source port, destination IP, destination port and protocol (5-tuple).
3. If exactly one network event matches, use its agent ID and ProcessGuid to find Sysmon Event ID 1 (process creation). This adds command line, parent process and hashes when available.
4. A custom Wazuh integration, configured and tested with AI-assisted Bash and jq scripts, performs these lookups, avoids repeated enriched alerts for the same session, and submits the result to rule `100231` (Level 8). Unmatched or ambiguous network events are explicitly identified rather than attributed to an arbitrary process.

## Validation

Three historical FortiGate logs were replayed through the automatic Wazuh pipeline. The original detection produced three alerts; enrichment produced two alerts, one per matched session.

| Session | Source port | Destination | Endpoint process | PID | Correlation |
|---|---|---|---|---|---|
| 1912 | 49701 | 192.168.246.30:8888 | splunkd.exe | 9048 | matched |
| 1847 | 49699 | 192.168.246.30:8888 | splunkd.exe | 9048 | matched |

Both connections originated from `192.168.245.20` (SOC-WINDOWS). A repeated log for session 1912 did not create a third enriched alert.

## Evidence

Wazuh Discover filter: `rule.id:100231 AND data.test_mode:"historical_replay"`.

The final dashboard view showed two indexed alerts with their session IDs, IP addresses, process image, PID, command line and matched status.

![F006 — Two automatically enriched firewall session alerts in Wazuh Discover](../screenshots/F006-final-automated-enrichment-dashboard.png)

*Final historical replay validation: two matched sessions (1847 and 1912).*

## Limitations

This is a lab implementation validated with historical replay, not a new live attack test or a production-ready correlation engine. The 900-second threshold is lab-specific. Production-scale performance and state retention were not validated; deduplication applies to enriched alerts, not original firewall alerts.

**Key lesson:** Firewall telemetry describes network activity; Sysmon helps identify the endpoint process behind it.
