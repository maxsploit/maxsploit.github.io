---
layout: post
title: "GOAD-Light: A Game of Thrones themed vulnerable AD lab"
tags: 'Active Directory' 
platform: "https://orange-cyberdefense.github.io/GOAD/"
difficulty: "Easy"
---

## Summary

GOAD-Light is a set of 3 VMs (2 DCs and a Windows Server) with a full AD environment populated with users and OUs named after popular Game of Thrones characters and places. With this lab, I was able to practice offensive techniques beginning with user enumeration, all the way up to full domain compromise. This post covers the attack path from the red team side, then the same activity from the blue team side: what it looks like in logs, how to detect it, and how to prevent it.

**Scope:** The 3 VMs were setup in my own home lab on virtualbox, and attacked with a Kali Linux virtual machine. No real systems were tested.

<!--red-->

## Recon

[What you scanned and what you found.]

```bash
nmap -sC -sV -oN scan.txt TARGET_IP
```

[Why you chose to investigate [SERVICE] first.]

## Foothold

[How you got initial access, and why you picked this path over the alternatives.]

```bash
[COMMAND WITH PLACEHOLDERS INSTEAD OF REAL VALUES]
```

## Privilege escalation

[What you enumerated, what stood out, and how you used it.]

## Red team takeaways

- [WHAT WORKED]
- [WHERE I GOT STUCK]
- [WHAT TO PRACTICE NEXT]

<!--blue-->

## What defenders would see

| Stage | Telemetry | What to look for |
|---|---|---|
| Recon | [FIREWALL / NETWORK LOGS] | [MANY PORTS PROBED FROM ONE SOURCE] |
| Foothold | [WEB / APP / AUTH LOGS] | [DESCRIBE THE SUSPICIOUS EVENT] |
| Privilege escalation | [ENDPOINT / PROCESS LOGS] | [DESCRIBE THE SUSPICIOUS EVENT] |

## Detection ideas

- **[DETECTION 1]:** [Log source, condition, and why it is a good signal.]
- **[DETECTION 2]:** [Log source, condition, and why it is a good signal.]
- **False positives:** [What normal activity could trigger these.]

## Hardening and prevention

- [FIX 1: patching, configuration, or removing an unneeded service]
- [FIX 2]
- [FIX 3]

## ATT&CK mapping

| Technique | ID | Stage |
|---|---|---|
| [TECHNIQUE NAME] | [T####] | [STAGE] |
| [TECHNIQUE NAME] | [T####] | [STAGE] |

## Blue team takeaways

- [WHAT WOULD HAVE CAUGHT THIS EARLIEST]
- [WHAT WOULD HAVE PREVENTED IT]

<!--end-->

## References

- [TOOL OR DOCUMENTATION LINK]
- [ANOTHER HELPFUL RESOURCE]
