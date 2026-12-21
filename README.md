# SOC Home Lab

**Security monitoring, detection engineering, network segmentation, firewall telemetry, incident investigation, and operational dashboards with Wazuh, FortiGate, Sysmon, Elastic Security, Windows 11, and Kali Linux.**

This repository documents an isolated, authorized Security Operations Center (SOC) home lab. It demonstrates a complete workflow: collect Windows telemetry, develop and test Wazuh detections, investigate controlled adversary simulations, validate recovery, and visualize results using saved SOC dashboards.

## Project at a Glance

| Area | Documented result |
|---|---|
| Infrastructure | Mixed VMware/VirtualBox lab with FortiGate segmentation, Wazuh all-in-one, Windows 11 agent, and Sysmon |
| Detection engineering | **9 exercises (D001–D009)** with tests, rule logic, and limitations |
| Incident response | **7 investigations (INC-001–INC-007)** with forensic evidence |
| Firewall investigations | **6 validated exercises (F001–F006)** |
| Endpoint detection and response | **4 validated exercises (EDR001–EDR004)** — telemetry, triage, hunting and response |
| Extended detection and response | **1 validated exercise (XDR001)** — cross-source correlation and case management |
| Monitoring | **2 custom Wazuh dashboards, 13 saved panels** |
| Evidence | **108 PNG screenshots** illustrating telemetry, detection, investigations, and monitoring |
| ATT&CK | Tactics and techniques mapped to observed lab behaviors |

## Explore the Project

- [Lab Architecture](/architecture/lab-overview.md)
- [Detection Engineering](/detections/)
- [FortiGate Firewall Investigations](/firewall/)
- [Endpoint Detection and Response](/edr/README.md)
- [Extended Detection and Response](/xdr/README.md)
- [Incident Investigations](/incidents/)
- [SOC Monitoring Dashboards](/dashboards/README.md)
- [MITRE ATT&CK Mapping](/mitre-attack/README.md)
- [Lessons Learned](/lessons-learned/README.md)

## Lab Architecture

The current architecture uses **VMware for FortiGate** and **VirtualBox for Wazuh, Windows, and Kali**. Two VirtualBox Host-Only networks are bridged into VMware so FortiGate provides the routed boundary between the attack zone and the internal SOC network.

| System | Role | Lab IP |
|---|---|---|
| Wazuh / Ubuntu Server | SIEM manager, indexer, dashboard | `192.168.245.10` |
| `SOC-WINDOWS` / Windows 11 Pro | Monitored endpoint (Wazuh agent `001`) | `192.168.245.20` |
| FortiGate `port3` | INTERNAL / SOC gateway | `192.168.245.40` |
| Kali Linux | Authorized adversary simulation | `192.168.246.30` |
| FortiGate `port2` | ATTACK-ZONE gateway | `192.168.246.40` |
| FortiGate `port1` | WAN / VMware NAT | `192.168.248.129` |

```text
Kali 192.168.246.30
        |
        v
FortiGate port2 192.168.246.40
        |
        | routed policy enforcement + traffic logging
        v
FortiGate port3 192.168.245.40
        |
        +--------------------+
        |                    |
SOC-WINDOWS              Wazuh
192.168.245.20       192.168.245.10
        |                    ^
        | Wazuh Agent        | FortiGate syslog
        +--------------------+
```

The baseline architecture includes a separate Kali NAT interface for Internet access. FortiGate enforces the routed lab boundary, not every possible Internet path. For INC-007, the direct Internet adapters/routes on Windows and Kali were removed during testing; this does not establish absolute isolation from the physical host.

[Detailed architecture](/architecture/lab-overview.md)

## Telemetry and Validation

Collected evidence includes Windows Security and System events, Sysmon process telemetry, selected SMB audit events, and correlated Wazuh alerts. Notable event IDs include **4625** (failed logon), **4720** (account creation), **4732** (local group addition), **5145** (file-share access check), and **7045** (new Windows service).

Initial integration was verified by running `net user` on the Windows endpoint, observing Sysmon **Event ID 1**, and confirming that matching events reached Wazuh.

<details>
<summary>Initial telemetry verification screenshots</summary>

![Wazuh Dashboard running](/screenshots/01-wazuh-dashboard-running.png)

*Wazuh manager and dashboard running.*

![Windows Agent active](/screenshots/02-windows-agent-active.png)

*Windows endpoint successfully connected to Wazuh.*

![Sysmon process creation](/screenshots/03-sysmon-process-creation.png)

*Sysmon Event ID 1 records the test command.*

![Sysmon events in Wazuh](/screenshots/04-sysmon-events-in-wazuh.png)

*Sysmon process telemetry appears in Wazuh.*

</details>

## Detection Engineering

Nine documented exercises include the rule design, relevant telemetry, positive/negative testing where performed, and practical limitations.

| ID | Focus | Documentation |
|---|---|---|
| D001 | `whoami` execution and user discovery | [Report](/detections/D001-whoami-execution.md) |
| D002 | Encoded PowerShell command execution | [Report](/detections/D002-encoded-powershell.md) |
| D003 | Repeated failed Windows logons | [Report](/detections/D003-repeated-failed-logons.md) |
| D004 | Suspicious scripting host–PowerShell process relationship | [Report](/detections/D004-scripting-host-powershell.md) |
| D005 | Suspicious scheduled task creation | [Report](/detections/D005-suspicious-scheduled-task.md) |
| D006 | Registry Run key persistence | [Report](/detections/D006-registry-persistence.md) |
| D007 | PowerShell network connection behavior | [Report](/detections/D007-powershell-network-connection.md) |
| D008 | SMB bulk document access (Wazuh rules `100170` / `100171`) | [Report](/detections/D008-smb-bulk-document-access.md) |
| D009 | Untrusted access to Wazuh through FortiGate (rules `100180` / `100181` / `100182`) | [Report](/detections/D009-untrusted-access-to-wazuh.md) |

**D008 example:** After collecting Windows Event **5145**, the lab validated a rule correlation for repeated document access requests. A controlled two-file test did not trigger the bulk rule; a ten-file test produced a Level 8 alert from `100171`. An access-check event alone does **not** establish a completed file transfer.

**D009 example:** FortiGate traffic logs are forwarded into Wazuh and decoded with `fortigate-firewall-v5`. Single denied attempts to the Wazuh server are retained as a non-alerting base match, three denied attempts from the same untrusted source within 60 seconds generate a Level 8 correlation alert (`100182`), and a separate Level 12 rule (`100181`) covers accepted traffic from outside the trusted SOC subnet. The accepted-access rule was validated synthetically with `wazuh-logtest`; the repeated-deny rule was validated live end to end.

## FortiGate Firewall Investigations

The V2 firewall module documents tested segmentation, explicit and implicit denies, live-to-historical session correlation, cumulative versus delta traffic counters, and interface-based SNAT. Live IPS monitor/block behavior was validated with a benign EICAR test and correlated with forward traffic session 2126; modern threat coverage is not established. Existing syslog integration is documented in D009.

[F005](/firewall/F005-suspicious-network-activity.md) extends the module with vertical/horizontal scan analysis and blocked-versus-permitted outbound connectivity. The associated multi-source C2 investigation is kept separate in INC-007.

[F006](/firewall/F006-firewall-siem-correlation.md) correlates long-lived FortiGate TCP sessions with Sysmon network and process events in Wazuh. Historical replay produced three detection alerts and two enriched session alerts.

[Firewall exercises and evidence](/firewall/README.md)

## Endpoint Detection and Response

[EDR001](/edr/EDR001-endpoint-telemetry-and-process-investigation.md) documents Elastic Agent enrollment, Windows process telemetry in Elastic Security, KQL searches, and visual investigation of a benign PowerShell → CMD → whoami process chain. The Windows lab endpoint uses controlled outbound connectivity through FortiGate to the Elastic Cloud trial.

[EDR002–EDR004 and evidence](/edr/README.md) cover alert triage, EICAR prevention, endpoint threat hunting and response actions.

## Extended Detection and Response

[XDR001](/xdr/XDR001-cross-source-alert-correlation.md) documents Windows authentication and Elastic Defend process alert correlation, Attack Discovery, authentication-session and process-entity validation, scoped network hunting, and case closure as an authorized simulation.

## Incident Investigations

Seven investigations reconstruct the activity, explain the observed evidence, and document remediation and verification.

| Incident | Scenario | Report |
|---|---|---|
| INC-001 | Multiple failed logins | [Investigation](/incidents/INC-001-failed-logins/investigation.md) |
| INC-002 | Suspicious PowerShell execution and process correlation | [Investigation](/incidents/INC-002-powershell/investigation.md) |
| INC-003 | Local administrator account creation and removal | [Investigation](/incidents/INC-003-admin-account/investigation.md) |
| INC-004 | SMB file access and telemetry coverage gap | [Investigation](/incidents/INC-004-smb-file-access/investigation.md) |
| INC-005 | Windows service persistence | [Investigation](/incidents/INC-005-service-persistence/investigation.md) |
| INC-006 | Multi-stage intrusion: RDP, service abuse, account changes, registry hive copies, SMB | [Investigation](/incidents/INC-006-multi-stage-intrusion/investigation.md) |
| INC-007 | HTTP C2 beaconing, remote discovery, encoded PowerShell and Defender monitoring remediation | [Investigation](/incidents/INC-007-c2-beaconing-and-defense-evasion/investigation.md) |

**Featured investigation — [INC-006](/incidents/INC-006-multi-stage-intrusion/investigation.md):** Reconstructed the path from full-port reconnaissance and RDP entry to SYSTEM-context service execution, administrative account changes, credential-store copy acquisition, SMB transfers, and recovery. This demonstrated **registry hive acquisition**, not credential-hash extraction or an interactive SYSTEM shell.

**Featured investigation — [INC-007](/incidents/INC-007-c2-beaconing-and-defense-evasion/investigation.md):** Correlated HTTP beacons, elevated agent execution, remote discovery, and Wazuh encoded PowerShell alerts. Six beacons averaged 45.6 seconds between requests; five GUID-confirmed encoded direct-child processes generated alerts. Identified a Defender collection gap, enabled the missing EventChannel, and validated detection and remediation-action alerts with EICAR.

## SOC Monitoring Dashboards

Two saved dashboards use the `wazuh-alerts-*` data view to turn indexed alerts into practical monitoring views.

| Dashboard | Panels |
|---|---|
| **SOC Security Overview** | Total and high-severity alerts, volume over time, most frequent rules, severity levels, MITRE ATT&CK tactics |
| **Authentication & Endpoint Activity** | Failed logons, RDP brute-force alerts, account creation, group changes, PowerShell detections, new services, SMB bulk-access alerts |

![SOC Security Overview](/screenshots/58-soc-security-overview.png)

*SOC Security Overview — saved Wazuh monitoring dashboard.*

[Dashboard 1 and 2: documentation, DQL filters, screenshots, and interpretation](/dashboards/README.md)

Dashboard counts depend on the selected time range and retention. An alert count is not a count of distinct incidents, and the absence of an indexed alert is not proof that an event did not occur.

## Skills Demonstrated

- Windows security auditing and Sysmon-based process correlation
- FortiGate segmentation, firewall policy validation, interface hardening, and syslog integration
- Wazuh deployment, agent configuration, alert analysis, correlation tuning, and rule validation
- Positive/negative detection testing and documenting coverage gaps
- Evidence-based SOC investigation, timeline reconstruction, and recovery verification
- MITRE ATT&CK technique mapping
- Building Wazuh security monitoring visualizations
- Elastic Security endpoint telemetry analysis and visual process investigation
- Cross-source alert correlation, AI narrative validation, and case management

## Scope and Safety

All attack simulations were authorized and performed in the lab with test accounts and synthetic data. For EDR001, the Windows lab endpoint was given restricted outbound access to Elastic Cloud; this exercise used benign commands only. The public-facing reports focus on detection and defensive analysis; registry hive exports, account secrets, password lists, and sensitive payloads are not part of the published evidence.

**Next:** [MITRE ATT&CK mapping](/mitre-attack/README.md) · [Lessons learned](/lessons-learned/README.md)
