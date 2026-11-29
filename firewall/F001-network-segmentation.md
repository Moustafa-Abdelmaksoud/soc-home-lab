# F001 — Network Segmentation & Policy Validation

**Status:** Validated in lab | **Date:** 2026-11-28

## Objective
Verify that the attack zone can reach only explicitly permitted services and cannot directly reach the SIEM.

## Environment
FortiGate VM 7.6.8, NAT operation mode. Kali: 192.168.246.30; Windows: 192.168.245.20; Wazuh: 192.168.245.10. FortiGate port2: 192.168.246.40/24; port3: 192.168.245.40/24; port1: 192.168.248.129/24 (DHCP). Default route via 192.168.248.2 on port1.

## Policy configuration
Observed with `show firewall policy`, in evaluation order:

| Policy | Source | Destination | Service | Decision |
|---|---|---|---|---|
| 2 ATTACK_TO_WAZUH_DENY | Kali | Wazuh | ALL | Deny |
| 4 ATTACK_TO_WINDOWS_ICMP | Kali | Windows | PING | Accept |
| 3 ATTACK_TO_WINDOWS_RDP | Kali | Windows | RDP | Accept |
| Implicit | Unmatched | Unmatched | Any | Deny |

All explicit policies had `logtraffic all`. Traffic enters port2 and exits port3 for these tests.

### Visual evidence

![F001 — Firewall policy order and network segmentation](../screenshots/F001-01-firewall-policies.png)

*The policy view shows explicit denial to Wazuh, permitted ICMP and RDP to Windows, and the implicit deny. NAT is disabled on the two allow policies. Implicit-deny logging is shown as disabled in this snapshot; the later logging validation is documented in F002.*

## Validation
| Test | Observed outcome |
|---|---|
| Kali ping Windows | Policy 4, accept, 4 packets each direction |
| Kali RDP Windows | Policy 3, server-rst at termination, bidirectional traffic |
| Kali ping Wazuh | Policy 2, four deny records |
| Kali TCP connection to Windows SMB | Implicit Deny in GUI after enabling logging |

See [F002](F002-traffic-log-analysis.md) for selected evidence.

## Investigation conclusions
Routing and authorization are separate. Return traffic can use the existing stateful session without a reverse allow policy; new independent connections require matching permission. A permitted RDP connection does not establish successful authentication.

## Limitations
Only the tested paths were validated. Kali retains a separate Internet NAT interface according to the existing architecture. NTP reported synchronized, but another peer showed a large offset; cross-device timestamp accuracy was not independently verified. No blanket claim about all network traffic or management-plane access is made.
