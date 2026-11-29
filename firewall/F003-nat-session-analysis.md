# F003 — NAT & Live Session Investigation

**Status:** Validated | **Date:** 2026-11-28 (UTC+2)

## Objective
Match a live firewall session to historical logs, distinguish cumulative and delta counters, and identify an original source after SNAT.

## Live RDP session
```shell
diagnose sys session filter clear
diagnose sys session filter src 192.168.246.30
diagnose sys session filter dst 192.168.245.20
diagnose sys session list
```

Selected observed fields:

```text
proto=6 proto_state=01 duration=59 expire=3598 timeout=3600 refresh_dir=both
statistic(bytes/packets/allow_err): org=84902/989/1 reply=711787/1374/1 tuples=2
hook=pre dir=org act=noop 192.168.246.30:41296->192.168.245.20:3389
hook=post dir=reply act=noop 192.168.245.20:3389->192.168.246.30:41296
policy_id=3
serial=00000793
```

Hex serial 0x793 corresponds to decimal session ID 1939. Established TCP state is not proof of successful Windows authentication. Idle expiry can refresh with traffic; it is not total session age.

## Historical correlation
Filtered disk traffic logs using `execute log filter field sessionid 1939` after signing out. All six records shared the same five-tuple and policy.

| Time | Duration (s) | Action | Sent bytes | Received bytes | Sent delta |
|---|---:|---|---:|---:|---:|
| 18:55:23 | 121 | accept | 87863 | 717994 | 87863 |
| 18:57:23 | 241 | accept | 91964 | 725931 | 4101 |
| 18:59:24 | 361 | accept | 96723 | 769022 | 4759 |
| 19:01:24 | 482 | accept | 100891 | 777055 | 4168 |
| 19:03:25 | 603 | accept | 104925 | 784316 | 4034 |
| 19:04:24 | 660 | server-rst | 137283 | 906217 | 32358 |

Five interim updates (logid 0000000020) and one final record (0000000013). Approximate start 18:53:24. Use the final cumulative total, or sum complete deduplicated deltas, rather than summing cumulative snapshots. Session identifiers should be scoped to firewall, VDOM and time to avoid reuse ambiguity.

## Source NAT experiment
Central NAT was disabled. Temporarily enabled policy NAT on ICMP policy 4 with interface address translation (ippool disabled). RDP and Wazuh policies were untouched.

```shell
config firewall policy
    edit 4
        set nat enable
        set ippool disable
    next
end
```

Kali sent ten pings to Windows. Selected observed fields:

```text
time=19:16:31 sessionid=2117 srcip=192.168.246.30 dstip=192.168.245.20 proto=1 action="accept" policyid=4 trandisp="snat" transip=192.168.245.40 duration=69 sentbyte=840 rcvdbyte=840 sentpkt=10 rcvdpkt=10
```

Baseline session 1508 had trandisp="noop". The new log proves source translation to port3's address while retaining the original source. No independent endpoint capture was supplied. TCP/PAT attribution requires translated source address/port, destination address/port, protocol and time before extracting the original source. ICMP does not demonstrate TCP port translation.

## Cleanup
Policy 4 was restored to its original PING-only configuration. The subsequent policy verification on 2026-11-29 showed no enabled NAT, and the F004 HTTP traffic record for session 2126 explicitly recorded `trandisp="noop"`.
