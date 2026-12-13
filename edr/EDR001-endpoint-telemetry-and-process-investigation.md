# EDR001 — Elastic Defend: Endpoint Telemetry and Process Investigation

**Status:** Validated in the lab (10–13 December 2026).

## Objective

Deploy an EDR platform, verify Windows process telemetry, and investigate parent-child process relationships using Elastic Security.

## Environment

- Elastic Security Serverless trial with Endpoint Protection Complete.
- Windows endpoint: `SOC-WINDOWS` (192.168.245.20).
- Elastic Agent 9.6.0, enrolled in Fleet under `SOC-Windows-Policy`.
- Elastic Defend integration: `SOC-Windows-EDR`, configured for Data Collection initially.
- Outbound cloud access through FortiGate with DNS forwarding, NAT and restricted firewall policies. The existing Wazuh and Sysmon environment was retained.

## Telemetry validation

Fleet showed the agent as Healthy. Process events were visible in Discover in the `logs-endpoint.events.process-default` data stream after executing benign commands such as `whoami.exe` and `ipconfig.exe`.

Example KQL search:

```text
host.name : "soc-windows" AND agent.type : "endpoint" AND process.name : "whoami.exe"
```

Useful fields include `process.name`, `process.pid`, `process.command_line`, `process.parent.name`, `process.entity_id` and `user.name`.

## Process investigation

A controlled command was executed on the Windows VM:

```powershell
powershell.exe -NoProfile -Command "cmd.exe /c whoami.exe"
```

The Visual Event Analyzer displayed the following process chain on 13 December:

```text
powershell.exe
  └── cmd.exe
       └── whoami.exe
```

The direct parent of `whoami.exe` was `cmd.exe`. The original PowerShell session outside this displayed chain was not visible in the Analyzer.

Parent-child relationships can be verified by matching the child's `process.parent.entity_id` with the parent's `process.entity_id` on the same endpoint. These fields serve a similar investigation purpose to Sysmon ParentProcessGuid and ProcessGuid.

## Findings

| Validation | Result |
|---|---|
| Fleet enrollment | Healthy |
| Endpoint process telemetry | Observed in Discover |
| Visual process chain | Three related processes displayed |
| Activity classification | Benign — authorized lab test |

A terminated process is not necessarily a process blocked by EDR. The command `whoami.exe` can be used for user discovery, but its execution alone is not evidence of malicious activity.

## Scope

This exercise validates telemetry collection and process investigation, not malware prevention, alert generation, host isolation or XDR correlation. The post-installation Defender Antivirus status and full endpoint policy health were not independently verified in the supplied results.

**Key lesson:** Use EDR process context and raw event fields together to reconstruct activity before assigning a verdict.
