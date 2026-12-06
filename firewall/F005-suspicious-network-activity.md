# F005 — Suspicious Network Activity

**Status:** Validated in lab; Policy 4 restoration and CALDERA shutdown verified; post-cleanup TCP deny retest pending  
**Test dates:** 2026-11-29, 2026-12-03 and 2026-12-05; recovery 2026-12-06  
**Related investigation:** [INC-007 — C2 beaconing, remote execution and defense evasion](/incidents/INC-007-c2-beaconing-and-defense-evasion/investigation.md)

## Objective

Investigate vertical and horizontal reconnaissance and compare blocked versus permitted outbound traffic across the FortiGate boundary. Distinguish policy decisions from application-level communication and avoid interpreting a service name as a threat verdict.

## Environment

| System | Address / role |
|---|---|
| Kali | 192.168.246.30, attack zone |
| Windows | 192.168.245.20, monitored endpoint |
| Wazuh | 192.168.245.10, SIEM |
| FortiGate port2 | 192.168.246.40 |
| FortiGate port3 | 192.168.245.40 |

Tests were authorized and confined to the lab. Direct default routes on the two test endpoints were removed for the C2 exercise; host-only networks do not prove absolute isolation from the physical host.

## Test 1 — Vertical port scanning (29 November)

A controlled TCP connect scan against the Windows endpoint tested five selected ports.

| Port | Observed scan state |
|---|---|
| 22/tcp | Filtered |
| 80/tcp | Filtered |
| 135/tcp | Filtered |
| 445/tcp | Filtered |
| 3389/tcp | Open |

The FortiGate GUI showed ten records around 16:33:15–16:33:20 UTC+2: nine denies and one permitted RDP record under Policy 3. Repeated attempts can create multiple records for one port. GUI service labels support interpretation, while the scan output identifies the selected ports. The scan did not establish exploitation.

## Test 2 — Horizontal port scanning (29 November)

A controlled TCP/445 scan across Wazuh and Windows returned filtered for both targets. Four deny records were visible around 17:19:42–17:19:43 UTC+2: two for Wazuh under explicit deny Policy 2 and two for Windows under implicit deny Policy 0. The scan used host-discovery suppression; the host-up label is not independent proof of reachability.

**Assessment:** Both tests show reconnaissance visibility and policy enforcement, not confirmed compromise. A filtered port alone does not identify which device dropped the traffic; the firewall records provide that context.

## Test 3 — Outbound connection baseline and authorized comparison

| Field | Blocked baseline — 3 December | Allowed test — 5 December |
|---|---|---|
| Source | 192.168.245.20 | 192.168.245.20 |
| Destination | 192.168.246.30 | 192.168.246.30 |
| Protocol / port | TCP/8888 | TCP/8888 |
| Direction | port3 → port2 | port3 → port2 |
| Policy ID | 0 | 4 |
| Action | Deny | Accept |
| Endpoint TCP test | Failed | Succeeded |
| Firewall counters | 0 sent/received bytes in observed records | 172 B sent / 92 B received |

The blocked baseline included five observed deny records from 12:55:31 through 12:55:46 UTC+2 sharing source port 52238. These are consistent with retries of the same attempt, not proof of five separate connections.

The permitted record appeared at 13:09:03 UTC+2 on 5 December, under the temporary policy named WINDOWS_TO_ATTACK_C2. The 264 B total is the sum of the displayed firewall counters, not HTTP payload size. The application label CALDERA_C2 matched the configured custom service; it is not evidence of an independent Application Control or IPS detection.

The TCP connectivity comparison establishes network reachability in the permitted test, not C2 on its own. Subsequent HTTP beacon traffic, endpoint process creation, remote discovery and security-monitoring remediation are documented in [INC-007](/incidents/INC-007-c2-beaconing-and-defense-evasion/investigation.md). No C2 deployment instructions are included.

## Recovery verification — 6 December

- Policy 4 returned to ATTACK_TO_WINDOWS_ICMP: port2 → port3, KALI_ATTACK → SOC_WINDOWS, PING, accept, all-session logging. The shown standard configuration did not include NAT.
- Kali-to-Windows ping returned 3/3 replies, 0% packet loss.
- CALDERA container showed Exited (0).
- A separate post-cleanup Windows-to-Kali TCP/8888 deny log and Docker restart-policy inspection were not supplied; do not claim those checks passed.

## Evidence inventory

The following filenames were assigned during the lab. The images are not yet present on the repository branch; links will be added after upload and verification.

| Evidence | Intended screenshot |
|---|---|
| Vertical scan | F005-01-vertical-port-scan.png |
| Vertical scan firewall logs | F005-02-vertical-scan-firewall-logs.png |
| Horizontal scan | F005-03-horizontal-port-scan.png |
| Horizontal scan firewall logs | F005-04-horizontal-scan-firewall-logs.png |
| Blocked TCP baseline | F005-05-outbound-connection-denied.png |
| Permitted TCP test | F005-06-outbound-connection-allowed.png |
| Permitted forward traffic record | F005-07-c2-firewall-allowed-traffic.png |

## Analyst takeaways

- Compare both connection direction and actual matching policy; stateful replies are not independent new outbound connections.
- Distinguish repeated packet attempts, sessions, alerts and distinct incidents.
- A firewall accept and a port/service label do not establish malicious activity; corroborate with endpoint identity and application traffic.
- Keep firewall policy evidence in F005 and the multi-source incident reconstruction in INC-007.
