# INC-007 — C2 Beaconing, Remote Execution & Defense Evasion

**Classification:** Authorized adversary emulation / simulated endpoint compromise  
**Assessment:** High potential impact (elevated remote execution); observed scope limited to one lab endpoint  
**Status:** Investigation and Defender monitoring validation completed  
**Incident date:** 5 December 2026 · **Remediation:** 6 December 2026  
**Related:** [F005 — Suspicious network activity](/firewall/F005-suspicious-network-activity.md)

## Executive summary

An authorized CALDERA/Sandcat exercise produced recurring HTTP communication between SOC-WINDOWS and Kali and successful remote discovery execution. Microsoft Defender initially classified the agent as a severe Trojan and quarantined it. A subsequent security configuration change preceded successful elevated agent execution. Wireshark, Sysmon, CALDERA, FortiGate and Wazuh provided complementary evidence.

Existing encoded PowerShell alerts (observed rule 100202) matched five of five GUID-confirmed encoded direct-child processes. A further three direct-parent PID matches had all-zero parent GUIDs. Defender events were initially absent from Wazuh; the missing EventChannel collection was corrected and validated with native configuration events and a benign EICAR test. No persistence or data exfiltration was established. No claim of automated C2 beacon detection is made.

## Scope and data sources

| Source | Evidence / role |
|---|---|
| Windows endpoint | SOC-WINDOWS, 192.168.245.20, Wazuh agent 001 |
| Kali / CALDERA | 192.168.246.30, observed TCP/8888 service; CALDERA UI version 5.4.0 |
| FortiGate | Firewall policy/traffic comparison (F005) |
| Wireshark | HTTP request/response and inter-beacon timing |
| Sysmon | Event 1 process identity and ancestry; Event 3 collection baseline |
| Defender | Local malware detection, remediation and configuration events |
| Wazuh | Archives, indexed alerts, rule validation and remediation |

All evidence is from a controlled lab with test accounts. The report focuses on defensive analysis and observed event metadata. The network changes and blocked baseline are covered in F005, not duplicated here.

## Timeline

The following uses UTC for comparison. Defender local times on Windows were interpreted as UTC−8, consistent with its observed UTC fields. CALDERA's operation UI displayed EST (UTC−5); FortiGate and Wazuh dashboard times were displayed at UTC+2. Source timestamps are preserved where correlation is uncertain.

| UTC date/time | Evidence | Finding |
|---|---|---|
| Dec 5 11:09:03 | FortiGate | Permitted connectivity test, Policy 4 (display 13:09:03 UTC+2) |
| Dec 5 12:05:23 | Defender 1116 | SandCat detected |
| Dec 5 12:05:28 | Defender 1117 | Quarantine reported successful |
| Dec 5 12:05:40 | Defender 5007 | Path exclusion change recorded |
| Dec 5 12:06:09.105 | Wireshark packet 18283 | Observed POST beacon |
| Dec 5 12:06:09.647 | Sysmon 1 | Agent process creation, PID 9048 |
| Dec 5 12:06:11.385 | Sysmon 1 | Direct PowerShell child PID 4748; history/screen clearing command |
| Dec 5 12:16:00–12:19:48 | Wireshark | Six repeated HTTP beacons |
| Dec 5 12:20:54 | CALDERA | Identify active user task shown successful, PID 8136 |
| Dec 5 12:21:43.262 | Sysmon 1 | PID 8136 creation with exact parent GUID |
| Dec 5 12:22:29–12:25:04 | Sysmon 1 | Four more encoded direct-child processes |
| Dec 5 12:32:11 | Wazuh | Further encoded PowerShell alerts; some parent GUIDs unavailable |
| Dec 6 11:23:36–11:23:37 | Wazuh archives | First two verified native Defender 5007 events after collection change |
| Dec 6 12:19:05.655 | Wazuh | EICAR detection alert 1116 |
| Dec 6 12:19:26.087 | Wazuh | EICAR remediation-action alert 1117 |

**Timestamp caveats:** the observed first beacon precedes the Sysmon creation timestamp by about 0.542 s. CALDERA's task time for PID 8136 also precedes its Sysmon process-creation time by about 49 s. The sources may represent different clocks or task lifecycle stages; the offsets were not measured independently. Do not force a causal order at sub-second resolution.

## Network investigation

The CALDERA agent listing showed PAW uwhiiz, host SOC-WINDOWS, contact HTTP, PID 9048, elevated, alive/trusted. Wireshark independently recorded TCP handshake packets 18280–18282, followed by HTTP POST requests to /beacon and server 200 OK responses. This is application-level evidence of C2 communication when combined with the known controlled emulation.



![HTTP C2 request and response capture](/screenshots/INC007-01-http-c2-traffic.png)

*TCP handshake and subsequent HTTP POST /beacon exchanges with 200 OK responses.*

A later request-only capture provided the following sample on 5 December:

| Frame | Time (UTC) | Captured frame length | Inter-arrival |
|---:|---|---:|---:|
| 5 | 12:16:00.261 | 955 B | — |
| 32 | 12:16:46.264 | 955 B | 46 s |
| 43 | 12:17:29.269 | 955 B | 43 s |
| 49 | 12:18:01.272 | 955 B | 32 s |
| 60 | 12:18:49.285 | 955 B | 48 s |
| 73 | 12:19:48.289 | 955 B | 59 s |

**Summary:** 6 requests, 5 intervals, approximately 228 s observation window; mean 45.6 s, range 32–59 s. Identical frame lengths are not proof of identical payloads. Variable intervals are compatible with jitter, but deliberate jitter was not established. Keep-alive packets are not application beacons. Periodic HTTP activity can also be legitimate, so process and task evidence are essential. Network and process attribution relies on the independent application and endpoint evidence above, rather than an exact Sysmon Event 3 flow match.



![Six observed HTTP beacons](/screenshots/INC007-02-beaconing-intervals.png)

*Six same-length HTTP request frames used for the inter-arrival calculation.*

## Endpoint investigation and indicators

Sysmon Event 1 recorded:

| Field | Observed value |
|---|---|
| Image | C:\Users\Public\splunkd.exe |
| PID | 9048 |
| ProcessGuid | {3f977765-fe31-6b13-5002-000000003500} |
| User | SOC-WINDOWS\socuser |
| Logon ID | 0x17e47a |
| Integrity | High |
| Parent | powershell.exe, PID 316; parent GUID all zero |
| SHA-256 | 2AFE6BBEE749D55918CF7D44E55920A0B344FEDF265E190CAC171CCBA3155091 |
| MD5 | 5A20CCFA524473560DE65FF943C0476D |
| IMPHASH | D42595B695FC008EF2C56AABD8EFD68E |

Additional lab-specific network indicators: 192.168.246.30:8888, HTTP POST /beacon. Defender named the file Trojan:Win64/SandCat.RTS!MTB (Threat ID 2147926848). The filename resembles a legitimate product component but appears in an unexpected location; a filename alone is not a malware signature. These indicators are evidence from this lab sample, not universal Sandcat indicators. 

### Confirmed process lineage

The raw archive search matched the agent's exact GUID to six direct PowerShell children:

| PID | UTC time (Dec 5) | Activity | Rule 100202 |
|---:|---|---|---|
| 4748 | 12:06:11.385 | History/screen clearing command | Not part of encoded-command test |
| 8136 | 12:21:43.262 | Encoded PowerShell; CALDERA active-user task PID | Detected |
| 6396 | 12:22:29.265 | Encoded PowerShell | Detected |
| 7124 | 12:23:19.271 | Encoded PowerShell | Detected |
| 3128 | 12:24:14.274 | Encoded PowerShell | Detected |
| 5664 | 12:25:04.293 | Encoded PowerShell | Detected |

The history clearing command's presence establishes attempted behavior, not deletion of Windows event logs or successful erasure of all shell history. CALDERA separately marked Identify active user as successful. One visible short encoded command was decoded during investigation as a Group Policy query; its execution result was not independently verified.



![CALDERA remote discovery result](/screenshots/INC007-03-remote-discovery-success.png)

*Identify active user reported successful on SOC-WINDOWS, task PID 8136.*

### Alert lineage and telemetry limitation

A rule 100202 search showed 16 indexed alerts for agent 001 in the selected 24-hour window. Eight matched parent PID 9048, of which five matched the exact nonzero agent GUID and three (3548, 5916, 3924) had zero GUIDs. The five GUID-confirmed encoded direct children all produced an alert: **5/5 for this specific sample**, not general detection coverage.

| Metric | Result |
|---|---:|
| Exact parent GUID matches / PID-based direct-parent alert matches | 5/8 (62.5%) |
| Zero parent GUID matches | 3/8 (37.5%) |
| Confirmed encoded direct-child matches generating rule 100202 | 5/5 |

The three zero-GUID events are probable rather than definitively attributed by GUID; the root cause of missing GUIDs was not established. This is a telemetry-quality limitation, not a rule failure. Multiple alerts can arise from a parent/child PowerShell chain, so 16 alerts do not mean 16 distinct commands.



![Wazuh encoded PowerShell alerts](/screenshots/INC007-04-encoded-powershell-alerts.png)

*Rule 100202 matched visible encoded PowerShell process creation events. The 25 hits in this broad query are all Event ID 1 matches, not a count of encoded commands.*

## Defender and defense impairment

Local Microsoft Defender records established an initial severe Trojan detection and successful quarantine (1116/1117, zero error code). Event 5007 later recorded a path-exclusion addition shortly before the elevated agent process was observed. This is evidence of a security configuration modification during the emulation; the event does not independently establish which actor made the change.

Other Event 5007 records involved MAPS failure timestamps and platform diagnostics. These operational changes must not automatically be classified as malicious.

## SIEM gap investigation and remediation

### Before

- Defender 1116, 1117 and 5007 existed on the endpoint on 5 December.
- No matching native events appeared in Wazuh alerts or the dated archive. The local agent configuration had no explicit Defender channel entry, and a search of shared agent configuration found none; the agent belonged to default.
- Sysmon records were already collected, so general Wazuh agent connectivity did not explain the source-specific gap.



![Defender alert search before remediation](/screenshots/INC007-05-defender-alert-collection-gap.png)

*No matching Defender alerts before enabling the missing channel.*

### Corrective action

The Defender Operational EventChannel was added to the Windows agent. The local approach avoided changing other agents in the default group. The service returned to Running and its log reported it was analyzing the channel.

The relevant defensive configuration is:

```xml
<localfile>
  <location>Microsoft-Windows-Windows Defender/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

The initial text search also returned unrelated Sysmon registry and Linux sudo events. A structured match on agent 001 and the exact channel was required before claiming native event ingestion.

### After

| Validation | Observed result |
|---|---|
| Native Defender archive ingestion | Two Event 5007 records initially observed on Dec 6 |
| Indexed configuration alerts | Four Event 5007 hits in a 48-hour window after the change |
| EICAR test | Virus:DOS/EICAR_Test_File, both 1116 and 1117 indexed |
| EICAR alert interval | 20.432 s between displayed alert timestamps |



![Defender Event 5007 alerts](/screenshots/INC007-06-defender-configuration-alerts.png)

*Four indexed configuration-change events after enabling collection.*


![EICAR detection and remediation alerts](/screenshots/INC007-07-eicar-detection-remediation-alerts.png)

*Event 1116 matched rule 62123, level 12; Event 1117 matched rule 62124, level 3.*

EICAR is a benign antivirus test, not another C2 execution. The two indexed events validate detection and remediation-action visibility. The EICAR detection matched rule **62123 (level 12)** and the remediation-action event matched rule **62124 (level 3)**. The specific EICAR action/status was not displayed, and 20.432 s is the alert timestamp difference, not independently measured antivirus response latency. No custom Defender rule was required for this test. The historical Sandcat detection remains a local-log finding, not a retroactively ingested alert.

## ATT&CK mapping

| Technique | Observed evidence / limit |
|---|---|
| [T1071.001 — Web Protocols](https://attack.mitre.org/techniques/T1071/001/) | HTTP C2 request/response capture |
| [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/) | Sysmon process creation, encoded PowerShell alerts |
| [T1027 — Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/) | Base64-encoded command arguments observed; not proof of successful evasion by encoding |
| [T1033 — System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/) | CALDERA active-user discovery task reported success |
| [T1615 — Group Policy Discovery](https://attack.mitre.org/techniques/T1615/) | Decoded query observed; task output unverified |
| [T1036.005 — Match Legitimate Resource Name or Location](https://attack.mitre.org/techniques/T1036/005/) | Sandcat sample using a legitimate-looking executable name |
| [T1685 — Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) | Defender exclusion modification; historically mapped to T1562.001 |

Mapping describes observed emulation behaviors, not independent detection of every technique.

## Final assessment and lessons

- Network permission, application communication, endpoint execution and data exfiltration are distinct claims.
- Exact nonzero process GUIDs provide stronger attribution than PID alone; all-zero values must not be treated as a common identity.
- Diagnose missing collection before writing new rules; validate the complete event-to-alert pipeline after correction.
- Encoded PowerShell coverage was validated for the confirmed sample, while general detection coverage, automated beacon detection, persistence and exfiltration were not demonstrated.
- EICAR verifies the repaired monitoring path without repeating the live agent experiment.

## References

- [Microsoft Defender event collection in Wazuh](https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/win-defender-logs-collection.html)
- [MITRE ATT&CK defense impairment detection strategy](https://attack.mitre.org/detectionstrategies/DET0497/)
- [EICAR antivirus test file](https://www.eicar.org/download-anti-malware-testfile/)
