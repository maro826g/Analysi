# Analysi: a purple team lab (attack, detect, respond)

**Target app:** [DVHRA](https://github.com/maro826g/damn-vuln-app), a vulnerable Spring Boot HR portal I wrote to practice secure coding.
**Write-up:** [Under the Hood of DVHRA: Root Cause Analysis & Mitigations](https://medium.com/@amro.khaledo826/under-the-hood-of-dvhra-root-cause-analysis-and-mitigations-in-modern-web-apps-9787a081a61e)

## Why I built this

DVHRA taught me how SQLi, XSS, SSRF and IDOR happen in code and how to patch them. It didn't show me what the defender sees. So in this lab I put a WAF in front of DVHRA, send its logs to Wazuh, and attack it from Kali to see what gets blocked, what gets logged, and what slips through.

The next step is to have Wazuh block an IP that keeps attacking. That part is not built yet (see Status).

Everything runs in VMware on an isolated host-only network, so nothing I do here can reach outside the lab.

## Status

| Block | What | Status |
| :--- | :--- | :--- |
| 1 | Lab network, DVHRA in Docker, baseline attacks | Done |
| 2 | Nginx + ModSecurity (OWASP CRS) in front of DVHRA | Done |
| 3 | Wazuh server and agent, ModSecurity logs flowing in | Done |
| 4 | Custom decoder, detection rules, automatic IP block | Next |
| 5 | Shuffle and DFIR-IRIS for triage and case creation | Planned |

## Architecture

![Analysi architecture (data flow diagram)](diagrams/analysi-architecture.drawio.Block4.png)

This is the target design for Block 4. Blocks 1 to 3 are built. The decoder, the rules and the Active Response step are still to do.

## How a request flows

1. Kali sends a request to Nginx on port 80.
2. ModSecurity (OWASP CRS) scores the request. At a score of 5 or more it returns `403 Forbidden`.
3. Clean requests go to DVHRA on `127.0.0.1:8085`. Only Nginx, running on the same machine, can reach it.
4. ModSecurity writes every transaction to a JSON audit log.
5. The Wazuh agent on the target sends new log lines to the manager over TCP 1514.
6. The manager decodes the JSON. Rules then decide what becomes an alert. *(Custom rules: Block 4)*
7. A repeat offender gets blocked on the target with `iptables` for 120 seconds. *(Block 4)*

## Lab setup

| Host | Role | IP (`192.168.50.0/24`) | Status |
| :--- | :--- | :--- | :--- |
| Windows host | Wazuh dashboard (HTTPS 443) and SSH admin. Allowlisted so I can't lock myself out | `192.168.50.1` | Active |
| Kali Linux | Attacker (`curl`, Burp Suite, `nmap`) | `192.168.50.10` | Active |
| Target_Ubuntu 24.04 | Nginx + ModSecurity on :80, DVHRA on 127.0.0.1:8085, Wazuh agent, `iptables` | `192.168.50.20` | Active |
| Wazuh_Manager | Wazuh server, indexer and dashboard | `192.168.50.30` | Active |
| Shuffle + DFIR-IRIS | Alert triage and incident cases | `192.168.50.40` | Planned (Block 5) |

## Tools

- Ubuntu Server 24.04, Docker, Spring Boot (DVHRA)
- Nginx 1.24.0, libmodsecurity3 3.0.12, OWASP CRS 3.3.5
- Wazuh manager and agent 4.14.11
- Kali Linux, curl, Burp Suite, nmap
- VMware Workstation Pro, draw.io
- Planned: Shuffle, DFIR-IRIS

## What I found so far

- **Rule 920350 fires on every request** when I browse by IP address (it flags a numeric Host header). It is baseline noise, so my Wazuh rules will ignore it.
- **SSRF with `127.0.0.1` is blocked, but `localhost` gets through** at paranoia level 1. The WAF only catches the numeric form, so the app-level allow-list I wrote in the patched DVHRA is the real fix. I plan to catch it in Wazuh as well.
- **Out of the box, Wazuh does not alert on these events.** They decode fine, but only match the generic rule 1002 (level 2), which is below the default alert threshold of 3. They sit in `archives.json` until I write rules for them.
- **The audit log stores full request headers, including cookies.** Fine in a lab, not something to copy into production.

## Problems I hit

- VMware Workstation Player has no snapshots and no Virtual Network Editor. I switched to Workstation Pro.
- The Wazuh install failed with `No space left on device`. The default 24 GB LVM root volume was too small, so I extended it to the full 50 GB disk.
- DVHRA was reachable directly on port 8085, which skips the WAF. I rebound it to `127.0.0.1`.

## What Block 4 will add

- A decoder that copies `client_ip` into `srcip`, because Wazuh's `firewall-drop` only works with that field.
- Rules for SQLi, XSS, SSRF (including the `localhost` case) and IDOR-style enumeration, tagged MITRE T1190.
- A rule that fires when one IP triggers 3 or more attacks in 30 seconds.
- Active Response: `firewall-drop` on the target for 120 seconds, with `192.168.50.1` allowlisted.

## Limitations

- Blocking by IP breaks down behind shared NAT, and spoofed addresses defeat it.
- The SSRF rules are a denylist, so they only catch patterns I thought of.
- This is a small lab, not a production design.

## Lab notes

Step-by-step notes and evidence for each block are in `lab-notes/` and `evidence/`.
