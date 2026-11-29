# F004 — IPS & Security Profiles

**Status:** In progress | **Date:** 2026-11-29

## Objective
Compare IPS monitor and block behavior using a benign EICAR test and correlate security alerts with traffic logs.

## Verified prerequisites
FortiGate VM 7.6.8 evaluation license. Observed via GUI and `diagnose autoupdate versions` / `diagnose autoupdate status`:

| Component | Observed version/status |
|---|---|
| IPS engine | 7.01200 (September 2026) |
| Attack definitions | 6.00741 (December 2015) |
| Virus definitions | 1.00000 (April 2018) |
| Botnet domain database | 0.00000 |
| FortiGuard network | unavailable |
| Scheduled updates | enabled |
| Service contract expiry | n/a |

The IPS signature selector returned Eicar.Virus.Test.File, default Pass, target Server/Client, OS All. Monitor was selected in the Add Signatures dialog. This confirms signature visibility only, not sensor creation or successful inspection.

## Planned validation
1. Save and verify a dedicated EICAR-only IPS sensor.
2. Use authorized local test traffic in monitor mode, then block mode.
3. Record actual IPS action and correlate traffic by session ID, device and time.
4. Restore temporary policy changes.

No real malware or vulnerability exploitation is needed. No actual IPS alert or prevention outcome has yet been observed. Old signatures and unavailable update services limit coverage; lack of an alert cannot establish safety.

## Analyst takeaways
Distinguish detection from prevention and successful exploitation. Confirm affected software and patch status, correlate endpoint and network evidence (Sysmon 1/3/22 where enabled), and assess impact before escalation. Changes to production prevention policies require appropriate authorization and false-positive review. Log4j and botnet examples discussed during training were hypothetical, not observed incidents.
