# FortiGate Firewall Investigations — V2

Hands-on SOC analyst exercises using FortiOS 7.6.8 in the existing isolated lab. See [architecture](../architecture/lab-overview.md) and [D009](../detections/D009-untrusted-access-to-wazuh.md) for the previously validated syslog integration.

| ID | Exercise | Status |
|---|---|---|
| F001 | [Network segmentation and policy validation](F001-network-segmentation.md) | Validated |
| F002 | [Traffic log investigation](F002-traffic-log-analysis.md) | Validated |
| F003 | [NAT and session analysis](F003-nat-session-analysis.md) | Validated |
| F004 | [IPS and security profiles](F004-ips-security-profiles.md) | Validated; Windows cleanup confirmation pending |
| F005 | Suspicious network activity | Planned |
| F006 | Multi-source firewall investigations extending D009 | Planned |

Evidence consists of selected CLI log fields transcribed from the lab sessions of 28–29 November 2026, plus observations from the GUI. These are excerpts, not complete forensic exports. F001 includes a firewall policy screenshot, and F004 includes the IPS monitor and block screenshots. No production readiness or modern IPS coverage is claimed.
