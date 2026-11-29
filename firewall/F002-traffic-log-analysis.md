# F002 — Firewall Traffic Log Investigation

**Status:** Validated | **Date:** 2026-11-28 (UTC+2)

## Objective
Interpret allow, deny and termination records; close an implicit-deny logging visibility gap.

## Collection
```shell
execute log filter reset
execute log filter device disk
execute log filter category traffic
execute log filter field subtype forward
execute log filter field srcip 192.168.246.30
execute log display
```

## Evidence (selected original fields)
```text
time=17:50:04 srcip=192.168.246.30 dstip=192.168.245.20 proto=1 action="accept" policyid=4 sessionid=1508 duration=63 sentbyte=336 rcvdbyte=336 sentpkt=4 rcvdpkt=4 trandisp="noop"
time=17:50:09 srcip=192.168.246.30 srcport=57786 dstip=192.168.245.20 dstport=3389 proto=6 action="server-rst" policyid=3 sessionid=1512 duration=46 sentbyte=123235 rcvdbyte=854465 trandisp="noop"
time=17:50:21 srcip=192.168.246.30 dstip=192.168.245.10 proto=1 action="deny" policyid=2 sessionid=1516 duration=0 sentbyte=0 rcvdbyte=0 crscore=30 craction=131072 crlevel="high"
```

Four denied ICMP records appeared from 17:50:18 to 17:50:21 (session IDs 1513–1516). The high threat-weight classification is not independently sufficient for incident escalation. The RDP server reset indicates session termination, not policy rejection.

## Visibility gap
Implicit denies initially did not appear. After the logging configuration step below, the GUI showed three SMB deny records from Kali to Windows between 18:22:03 and 18:22:05, labelled Implicit Deny.

```shell
config log setting
    set fwpolicy-implicit-log enable
end
```

The setting changes logging, not the forwarding decision. The three records might be TCP retransmissions; independent attempts were not established.

## SOC workflow
Pivot by source, destination, port, protocol, time range, policy and session ID. For RDP authentication, examine Windows Security 4624 (type 10) or relevant 4625 events and correlate time and endpoint identity. Firewall session IDs are not Windows logon IDs. A traffic log does not prove compromise. Disk logs may appear after session expiry or buffering; account for this before declaring a gap.

## Limitations
The SMB verification is based on GUI observations rather than a raw export. Application labels with appcat=unscanned do not prove deep application inspection. Enabling implicit-deny logging may increase production ingestion volume.
