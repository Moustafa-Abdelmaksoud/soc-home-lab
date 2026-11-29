# F004 — IPS Detection, Prevention & Traffic Correlation

**Status:** Validated in lab — FortiGate cleanup verified; Windows cleanup confirmation pending  
**Date:** 2026-11-29 (UTC+2)

## Objective

Validate the difference between network-policy authorization, IPS signature detection and content prevention. Correlate client results, IPS alerts and forward traffic records using a controlled, benign EICAR test in the isolated SOC Home Lab.

## Environment and coverage limitations

| Component | Observed value |
|---|---|
| FortiOS | 7.6.8 |
| VM license | Evaluation |
| IPS engine | 7.01200 (September 2026) |
| Attack definitions | 6.00741 (December 2015) |
| Virus definitions | 1.00000 (April 2018) |
| Botnet domain database | 0.00000 |
| FortiGuard network | Unavailable |
| Scheduled updates | Enabled |

The installed Eicar.Virus.Test.File signature (29844) was available despite stale definitions. The test validates this local signature only, not current threat coverage. The GUI did not show a paid FortiGuard service subscription; update connectivity was also unavailable.

## Configuration

Kali (192.168.246.30) initiated HTTP requests to a temporary Windows HTTP listener (192.168.245.20:80). The listener returned benign content first and then the standard 68-byte EICAR test response in memory. A temporary Windows firewall rule allowed TCP/80 from Kali only.

Existing FortiGate policy 4 was temporarily extended to HTTP, with NAT disabled and RDP/Wazuh policies left unchanged. Selected observed configuration:

```text
edit 4
    set service "PING" "HTTP"
    set utm-status enable
    set ips-sensor "SOC_LAB_EICAR"
    set logtraffic all
```

Dedicated sensor configuration observed before testing:

```text
edit "SOC_LAB_EICAR"
    set scan-botnet-connections disable
    config entries
        edit 1
            set rule 29844
            set status enable
            set log enable
            set log-packet disable
            set action pass
        next
    end
```

Only the signature action was changed to block for the prevention comparison.

## Validation results

| Test | Time | Client source port | Client result | FortiGate result |
|---|---|---:|---|---|
| Normal HTTP baseline | 10:31:10 | 49102 | HTTP 200; 17-byte normal response | Accept, policy 4 |
| EICAR monitor | 10:36:34 | 41624 | HTTP 200; complete 68-byte response | IPS detected |
| EICAR block | 10:45:39 | 51672 | TCP established; timeout after 10 seconds, zero bytes received by curl | IPS dropped |
| Block session end | 10:47:14 | 51672 | — | Session 2126, close, UTM block |

Times are firewall GUI/CLI event times. Client HTTP date headers were UTC; no packet capture was collected. IPS results above are transcribed from GUI observations, not full raw IPS log exports.

### Monitor mode

Observed IPS GUI fields: type=utm, subtype=ips, eventtype=signature, attack=Eicar.Virus.Test.File, attackid=29844, action=detected, profile=SOC_LAB_EICAR, policyid=4, severity=Information. The complete response reached the client. Detection did not imply prevention.

![F004 — IPS monitor detection](../screenshots/F004-02-ips-monitor-detection.png)

*Monitor test at 10:36:34: Eicar.Virus.Test.File (29844), action=detected, policy 4.*

### Block mode

The client established TCP and sent its HTTP request but timed out without receiving HTTP response bytes. The IPS GUI recorded action=dropped for the same signature and profile. The analyst identified session 2126 for follow-up and queried the traffic log:

![F004 — IPS block detection](../screenshots/F004-03-ips-block-detection.png)

*Block test at 10:45:39: the same signature and profile, action=dropped, policy 4.*

```shell
execute log filter reset
execute log filter device disk
execute log filter category traffic
execute log filter field sessionid 2126
execute log display
```

Selected original forward traffic log fields:

```text
date=2026-11-29 time=10:47:14 tz="+0200" logid="0000000013"
type="traffic" subtype="forward" vd="root"
srcip=192.168.246.30 srcport=51672 srcintf="port2"
dstip=192.168.245.20 dstport=80 dstintf="port3"
sessionid=2126 proto=6 action="close" policyid=4
policyname="ATTACK_TO_WINDOWS_ICMP" service="HTTP" trandisp="noop"
duration=94 sentbyte=247 rcvdbyte=112 sentpkt=3 rcvdpkt=2
utmaction="block" countips=1 utmref=65532-14
```

The client source port, endpoints, protocol, policy, timing and UTM result support the correlation. The full IPS detail record containing the session ID was not supplied as a raw export. The network counters include protocol traffic and cannot be equated to HTTP body delivery; the exact composition of 112 received bytes was not established.

## Investigation conclusion

**Classification:** True positive — authorized benign security test, not a compromise.

The IPS detected the same signature in both modes and prevented delivery of the test content in block mode. TCP establishment and a forward log with action=close do not contradict an IPS drop or utmaction=block. In this exchange the initiating client is Kali, while the detected content originated in the Windows HTTP response; source IP alone does not identify the content producer.

For real incidents, validate asset/software exposure, check actual prevention action, and correlate endpoint/process and network evidence before escalation. Signature-based inspection has coverage limitations, including encrypted traffic and unknown threats.

## Cleanup

FortiGate policy 4 was restored, verified by the final `show firewall policy 4` output: PING only, accept, logtraffic all, no attached IPS sensor or enabled UTM or NAT shown. The dedicated sensor can remain detached for future tests.

Windows cleanup instructions: stop and close the temporary HTTP listener and remove the SOC-LAB-HTTP firewall rule. Confirmation of these Windows actions has not yet been supplied.

## Evidence scope

This report records observed CLI excerpts and GUI/client results. The two linked FortiGate screenshots provide visual evidence of monitor and block actions. Client curl results are transcribed from the lab; client screenshots are not included in the repository. No production protection claim or live malware execution is made.
