# XDR001 — Brute Force to System Discovery

**Date:** December 21, 2026 | **Platform:** Elastic Security | **Host:** soc-windows | **User:** socuser

**Outcome:** Benign Positive — Authorized Security Simulation. Case closed, medium severity.

## Objective and scope

Validate cross-source alert correlation, analyst-led evidence verification and case management using Windows Security Event Logs and Elastic Defend. Both sources originate from one lab endpoint; independent identity-provider, email and firewall correlation were not tested here.

## Detection engineering

| Rule | Source | Logic | ATT&CK |
|---|---|---|---|
| XDR-LAB - Multiple Failed Logon Attempts | logs-system.security-* | KQL threshold, at least 3 events grouped by host.name and user.name | T1110 |
| XDR-LAB - System Discovery Sequence | logs-endpoint.events.process-* | EQL ordered process starts within 2 minutes, same host and user | T1033, T1082, T1016 |

Both rules used medium severity, risk score 47, one-minute schedule and four-minute additional look-back.

Authentication KQL:

```kql
event.code : "4625" and host.name : "soc-windows"
```

Discovery EQL:

```eql
sequence by host.name, user.name with maxspan=2m
  [process where event.type == "start" and process.name : "whoami.exe"]
  [process where event.type == "start" and process.name : "hostname.exe"]
  [process where event.type == "start" and process.name : "ipconfig.exe"]
```

These are controlled lab rules, not production-ready detections. Failed logons alone do not prove brute force; the discovery rule does not require a shared parent or authentication session.

## Troubleshooting: repeated alerts

An initial view showed 17 alerts despite only two scenario runs. Execution history showed repeated Manual executions, including three consecutive runs creating one alert each at 16:10:39, 16:10:42 and 16:10:45 local time. Two sampled threshold alerts had the same original time (13:51:40.150 UTC) and count (3), but different execution UUIDs and alert UUIDs. The operator confirmed repeatedly selecting Manual run. This supports historical reprocessing as the explanation for the sampled duplicates, not fresh authentication activity. It does not establish the origin of every alert.

Previous alerts were closed and the scenario was repeated; the open-alert view then showed two alerts, one per rule. Closing alerts is workflow cleanup, not a deduplication fix. Execution-history and rule-definition screenshots were reviewed during the exercise but are not included in the published evidence set.

## Attack Discovery

Elastic grouped the two medium alerts into one potential attack named **Brute Force to Discovery Chain**, involving the same host and user. The generated narrative is an investigation hypothesis, not proof of credential compromise.

![Attack Discovery overview](/screenshots/XDR001-01-attack-discovery-overview.png)

![Correlated attack narrative](/screenshots/XDR001-02-correlated-attack-narrative.png)

## Authentication investigation

Time window: 16:30–16:37 (UTC+2). All times below are local.

| Time | Event | Observation |
|---|---|---|
| 16:32:40.491 | 4625 | Failed logon |
| 16:32:42.996 | 4625 | Failed logon |
| 16:32:46.699 | 4625 | Failed logon |
| 16:32:59.937 | 4624 | Successful logon record, 0x6a204bb |
| 16:32:59.937 | 4624 | Successful logon record, 0x6a204f8 |

Source IP 127.0.0.1, Logon Type 2 (interactive), user socuser. Two successful records do not necessarily represent two independent human logins. The loopback address and interactive type support the local simulation context.

![Authentication events](/screenshots/XDR001-03-authentication-events.png)

## Endpoint and session correlation

The successful logon TargetLogonId **0x6a204f8** matched Elastic Defend process.Ext.authentication_id on the same endpoint.

| Time | Process | Parent |
|---|---|---|
| 16:33:55.577 | powershell.exe | explorer.exe |
| 16:34:01.050 | whoami.exe | powershell.exe |
| 16:34:04.478 | HOSTNAME.EXE | powershell.exe |
| 16:34:08.144 | ipconfig.exe | powershell.exe |

The three discovery processes shared the PowerShell parent entity ID, providing process-instance correlation beyond name or PID matching. The matching authentication identifier links the process activity to the observed successful logon session, not to the failed attempts themselves. A prior PowerShell event lacked an authentication identifier in the displayed results.

![Endpoint process correlation](/screenshots/XDR001-04-endpoint-process-correlation.png)

Session pivot in Discover:

```kql
host.name : "soc-windows" and event.category : "process" and process.Ext.authentication_id : "0x6a204f8"
```

The session search displayed 62 documents, including ordinary background processes. Document count is not a count of malicious executions.

![Authentication session hunt](/screenshots/XDR001-05-authentication-session-hunt.png)

## Network investigation

Endpoint network telemetry returned 43 documents for the host and selected seven-minute window. Targeted searches for the investigated session/process chain returned zero matching documents. This does not establish absence of network activity, C2 or lateral movement outside the searched scope. Network authentication identifiers were absent in some displayed records, limiting session-based correlation.

## Case management

Created **XDR-001 - Brute Force to System Discovery** from Attack Discovery, with two alerts, one associated host and one associated user. Assigned the case, retained medium severity, and moved it from Open to In progress to Closed. Five investigation notes captured triage, authentication, endpoint/session correlation, network investigation and final assessment.

![Case created](/screenshots/XDR001-06-case-created.png)

![Initial triage](/screenshots/XDR001-07-initial-triage.png)

![Authentication investigation](/screenshots/XDR001-08-authentication-investigation.png)

![Endpoint and session investigation](/screenshots/XDR001-09-endpoint-session-investigation.png)

![Network investigation](/screenshots/XDR001-10-network-investigation.png)

![Final assessment and closure](/screenshots/XDR001-11-final-assessment-and-closure.png)

## Final assessment and response

Benign Positive — Authorized Security Simulation. The rules correctly detected the intended behaviors; the activity was authorized, not a confirmed intrusion. No containment or eradication was warranted for the controlled test. Case closure is shown in the evidence; the operator also verified the attack and associated alerts were closed, with those additional screenshots intentionally omitted.

## Lessons and limitations

- Separate event time from alert creation time and inspect execution history before counting incidents.
- Validate AI-generated narratives against raw telemetry and stable correlation identifiers.
- Scope negative search results to available telemetry, fields and time range.
- Production deployment would require baseline tuning, broader coverage, deduplication testing and validation against legitimate administrative activity.
- No actual credential theft, remote intrusion, C2, or enterprise-wide XDR coverage was established.

[Back to XDR module](README.md)
