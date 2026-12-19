# EDR004 — Endpoint Response

**Status:** Validated in the lab (19 December 2026).

## Objective

Practice authorized containment, recovery, remote investigation and evidence collection using Elastic Defend response actions.

## Environment

- Windows endpoint: SOC-WINDOWS (192.168.245.20).
- Elastic Defend 9.6.0; SOC-Windows-EDR policy.
- Controlled home lab; no real compromise or production disruption.

## S01 — Host isolation

A baseline TCP connectivity test to 1.1.1.1:443 succeeded. After issuing Isolate host, the same test failed while the endpoint remained Healthy and displayed Isolated in Elastic.

```powershell
Test-NetConnection 1.1.1.1 -Port 443
```

![Figure 1 — Connectivity before and after isolation.](../screenshots/EDR004-01-isolation-connectivity-test.png)

*Figure 1 — Connectivity before and after isolation.*

![Figure 2 — Endpoint marked Healthy and Isolated.](../screenshots/EDR004-02-endpoint-isolated.png)

*Figure 2 — Endpoint marked Healthy and Isolated.*

## S02 — Release host

The endpoint was released from isolation. A repeated TCP test returned TcpTestSucceeded: True and the Isolated label disappeared, as observed during the lab. This verifies restoration of the tested connection, not every network service.

## S03 — Process termination

The response console enumerated processes using `processes`. Notepad (PID 7060) was selected as a harmless test target.

![Figure 3 — Remote process enumeration.](../screenshots/EDR004-03-process-enumeration.png)

*Figure 3 — Remote process enumeration.*

```text
kill-process --pid 7060
```

![Figure 4 — Successful remote termination of Notepad.](../screenshots/EDR004-04-process-termination.png)

*Figure 4 — Successful remote termination of Notepad.*

A second process listing confirmed the PID disappeared, and the analyst observed the Notepad window close. In real investigations, verify the target identity, prefer a stable entity ID where supported, and consider evidence preservation and business impact before termination.

## S04 — Live response and evidence collection

The response console help displayed available commands.

![Figure 5 — Available response console commands.](../screenshots/EDR004-05-response-console-help.png)

*Figure 5 — Available response console commands.*

The following remote commands completed successfully:

```text
execute --command "hostname"
execute --command "ipconfig /all"
execute --command "netstat -ano"
get-file --path "C:\Windows\System32\drivers\etc\hosts"
```

Hostname returned SOC-WINDOWS; ipconfig returned the endpoint's network configuration; netstat returned socket and PID information (console output truncated). The hosts file was retrieved successfully, downloaded and opened by the analyst.

![Figure 6 — Successful remote file collection.](../screenshots/EDR004-06-remote-file-collection.png)

*Figure 6 — Successful remote file collection.*

File integrity hashing and forensic chain-of-custody validation were not performed.

## S05 — Response actions history

The analyst reviewed nine response actions, all reported successful:

| Action | Count |
|---|---:|
| isolate | 1 |
| release | 1 |
| processes | 2 |
| kill-process | 1 |
| execute | 3 |
| get-file | 1 |
| Total | 9 |

![Response actions history](../screenshots/EDR004-07-response-actions-history.png)

*Figure 7 — All nine response actions reported successful, including isolate and release. The separate post-release connectivity screenshot is not included.*

## Findings

Containment and recovery, process termination, remote commands, file retrieval and response auditing were practiced successfully. Other available actions such as memory dumps, script execution and malware scans were not tested.

**Key lesson:** Choose response actions based on investigation evidence, authorization and operational impact; verify outcomes and maintain an audit trail.
