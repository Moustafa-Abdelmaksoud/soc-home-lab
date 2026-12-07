# FortiGate Firewall Investigations — V2

Hands-on SOC analyst exercises using FortiOS 7.6.8 in the existing isolated lab. See [architecture](../architecture/lab-overview.md) and [D009](../detections/D009-untrusted-access-to-wazuh.md) for the previously validated syslog integration.

| ID | Exercise | Status |
|---|---|---|
| F001 | [Network segmentation and policy validation](F001-network-segmentation.md) | Validated |
| F002 | [Traffic log investigation](F002-traffic-log-analysis.md) | Validated |
| F003 | [NAT and session analysis](F003-nat-session-analysis.md) | Validated |
| F004 | [IPS and security profiles](F004-ips-security-profiles.md) | Validated |
| F005 | [Suspicious network activity](F005-suspicious-network-activity.md) | Validated |
| F006 | [Firewall and SIEM correlation](F006-firewall-siem-correlation.md) | Validated (historical replay) |

Evidence consists of selected CLI log fields transcribed from the lab sessions of 28–29 November and 3–7 December 2026, plus observations from the GUI. These are excerpts, not complete forensic exports. F001 includes a firewall policy screenshot, and F004 includes the IPS monitor and block screenshots. No production readiness or modern IPS coverage is claimed.

See [INC-007](/incidents/INC-007-c2-beaconing-and-defense-evasion/investigation.md) for the full C2 and endpoint investigation associated with F005.
