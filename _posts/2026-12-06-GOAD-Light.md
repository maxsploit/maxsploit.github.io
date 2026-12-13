---
layout: post
title: "GOAD-Light: A Game of Thrones themed AD lab Walkthrough"
tags: AD
platform: "https://orange-cyberdefense.github.io/GOAD/"
difficulty: "Easy"
series: GOAD-Light
series_order: 0
series_title: "Lab overview"
---

## Summary

GOAD-Light is a set of 3 VMs (2 DCs and a Windows Server) with a full AD environment populated with users and OUs named after popular Game of Thrones characters and places. This series covers several attack paths from the red team side, then the same activity from the blue team side: what it looks like in logs, how to detect it, and how to prevent it. The goal is not to show the easiest path to domain compromise, but rather showcasing many common vulnerabilities in domains and how they are exploited and prevented.

**Scope:** The 3 VMs were setup in my own home lab on virtualbox, and attacked with a Kali Linux virtual machine. No real systems were tested.

## Lab topology

![Topology of GOAD Lab](/assets/images/GOAD/GOAD-Light_schema.png){: loading="lazy"}
*Figure 1: GOAD-Light Schema.*

| Host | IP | Domain | Role |
|---|---|---|---|
| KINGSLANDING | 192.168.56.10 | sevenkingdoms.local | Domain Controller (forest root) |
| WINTERFELL | 192.168.56.11 | north.sevenkingdoms.local | Domain Controller (child domain) |
| CASTELBLACK | 192.168.56.22 | north.sevenkingdoms.local | Windows Server, MSSQL + web upload on port 80 |

Attacker box: Kali Linux at 192.168.56.104.

## Posts in this series

1. [Recon and null SMB sessions]({% post_url 2026-12-06-GOAD1 %})
2. [LLMNR poisoning and NTLMv1]({% post_url 2026-12-06-GOAD2 %})
3. [Password attacks and AS-REP roasting]({% post_url 2026-12-06-GOAD3 %})
4. [Credentialed enumeration and Kerberoasting]({% post_url 2026-12-08-GOAD4 %})
5. [MSSQL Server Privilege Escalation & Lateral Movement]({% post_url 2026-12-09-GOAD5 %})
6. [Finding Paths to Domain Compromise]({% post_url 2026-12-09-GOAD6 %})
7. [Conclusion and Final Findings]({% post_url 2026-12-12-GOAD7 %}) 

## Findings at a glance

| \# | Finding                                                          | Severity | Asset                            | ATT&CK    |
| --- | ----------------------------------------------------------------- | -------- | --------------------------------- | --------- |
| 1  | Anonymous (null) SMB sessions allowed                            | Medium   | WINTERFELL, KINGSLANDING          | T1078.002 |
| 2  | LLMNR/mDNS/NBT-NS fallback enabled, NTLMv1 in use                | High     | Domain-wide                       | T1557.001 |
| 3  | Weak account lockout threshold allows spraying                  | Medium   | Domain-wide                       | T1110     |
| 4  | `brandon.stark` has Kerberos pre-auth disabled                   | High     | north.sevenkingdoms.local         | T1558.004 |
| 5  | `hodor` account uses username as password                       | Critical | WINTERFELL                        | T1110.001 |
| 6  | Weak service account passwords (RC4 SPNs)                       | High     | sansa.stark, jon.snow, sql_svc    | T1558.003 |
| 7  | `sql_svc` has `SeImpersonatePrivilege`, local privesc to SYSTEM  | High     | CASTELBLACK                       | T1134.001 |
| 8  | `robb.stark` holds standing Administrators membership            | Critical | WINTERFELL / Domain-wide          | T1003.006 |
| 9  | `samwell.tarly` has write rights on a domain-linked GPO          | Critical | north.sevenkingdoms.local (STARKWALLPAPER) | T1484.001 |


## References

- Lab can be found here: https://orange-cyberdefense.github.io/GOAD/labs/GOAD-Light/
