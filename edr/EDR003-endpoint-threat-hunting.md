# EDR003 — Endpoint Threat Hunting

**Status:** Validated in the lab (19 December 2026).

## Objective

Use endpoint telemetry in Discover to investigate file indicators, process activity and network connections independently of alert generation.

## Environment

Elastic Security, `logs-*` data view, SOC-WINDOWS, 19 December 2026.

## S01 — Hash hunting

Example KQL:

```text
file.hash.sha256 : "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
```

One matching document was returned for eicar.com on soc-windows within the selected time range and data view. This does not establish absence elsewhere.

![Figure 1 — SHA-256 search for the EICAR test artifact.](../screenshots/EDR003-01-sha256-hunt.png)

*Figure 1 — SHA-256 search for the EICAR test artifact.*

## S02 — Process hunting

Example KQL:

```text
host.name : "soc-windows" AND event.category : "process" AND process.name : ("whoami.exe" OR "ipconfig.exe")
```

Four documents were displayed, including whoami.exe under SYSTEM with svchost.exe as parent and whoami.exe/ipconfig.exe under socuser with powershell.exe as parent. These were controlled discovery activities.

![Figure 2 — Process hunting results and execution context.](../screenshots/EDR003-02-process-hunt.png)

*Figure 2 — Process hunting results and execution context.*

## S03 — Network hunting

Example KQL:

```text
host.name : "soc-windows" AND event.category : "network" AND process.name : "powershell.exe" AND destination.ip : "1.1.1.1"
```

One displayed event associated PowerShell with a connection attempt from 192.168.245.20 to 1.1.1.1:443. The event alone does not establish successful application communication or C2.

![Figure 3 — Network telemetry attributed to PowerShell.](../screenshots/EDR003-03-network-hunt.png)

*Figure 3 — Network telemetry attributed to PowerShell.*

The process and network queries above are reproducible examples, not verbatim transcriptions of the partially visible search bars.

**Key lesson:** Pivot across file hashes, process context and network destinations; interpret results within the searched scope.
