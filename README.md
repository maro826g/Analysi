# Analysi — Purple Team Detection & Automated Incident Response Lab

> **Target Application:** [DVHRA (Damn Vulnerable HR App)](https://github.com/maro826g/damn-vuln-app) — *Custom-built in Spring Boot to practice secure coding & root-cause remediation*  
> **Companion Write-up:** [Under the Hood of DVHRA: Root Cause Analysis & Mitigations](https://medium.com/@amro.khaledo826/under-the-hood-of-dvhra-root-cause-analysis-and-mitigations-in-modern-web-apps-9787a081a61e)

## Overview
**Analysi** is an isolated, multi-stage purple-team lab built on VMware Workstation (`VMnet2`) that connects offensive exploitation, secure backend engineering, and SOC detection-and-response workflows.

At the core of the lab is **DVHRA (Damn Vulnerable HR App)**, a Spring Boot application I built from scratch to practice secure coding by intentionally engineering—and subsequently patching—real-world vulnerabilities (`SQLi`, `XSS`, `SSRF`, and `IDOR`). Its companion [Medium write-up](https://medium.com/@amro.khaledo826/under-the-hood-of-dvhra-root-cause-analysis-and-mitigations-in-modern-web-apps-9787a081a61e) breaks down how each flaw arises at the source-code level and walks through the exact code-level mitigations required to remediate them.

Layered around that target environment, the lab enforces defense-in-depth across multiple stages: inspecting and blocking malicious HTTP payloads at Layer 7 with **Nginx + ModSecurity (OWASP CRS)**, centralizing JSON telemetry in **Wazuh SIEM**, executing host-based containment via **Wazuh Active Response (`iptables`)**, and expanding into automated alert enrichment, triage playbooks, and incident case creation via **Shuffle SOAR** and **DFIR-IRIS**.

## Architecture
![Analysi Closed-Loop Detection & Response Architecture](diagrams/analysi-architecture.drawio.Block4.png)

## Lab Setup
| Host / Component | Role | VMnet2 IP (`192.168.50.0/24`) | Status |
| :--- | :--- | :--- | :--- |
| **Security Analyst (Windows Host)** | Wazuh Dashboard UI (`HTTPS :443`) & SSH Admin (`:22`) — Allowlisted | `192.168.50.1` | Active |
| **Kali Linux** | Attacker (`curl`, Burp Suite, `nmap`) | `192.168.50.10` | Active |
| **Target_Ubuntu (24.04)** | Nginx + ModSecurity `:80` → DVHRA `127.0.0.1:8085` + Wazuh Agent + `iptables` | `192.168.50.20` | Active |
| **Wazuh Manager (Ubuntu)** | SIEM Log Ingestion, Custom Decoders/Rules & Active Response | `192.168.50.30` | Active (Blocks 3–4) |
| **Shuffle SOAR + DFIR-IRIS** | Automated Alert Triage Playbooks & Incident Case Management | `192.168.50.40` | Planned (Block 5) |

## Tools
- **Target & Containerization:** Ubuntu Server 24.04, Docker, Spring Boot (custom-built **DVHRA**)
- **Reverse Proxy & WAF:** Nginx `1.24.0`, `libmodsecurity3` (`v3.0.12`), OWASP CRS `v3.3.5`
- **SIEM & Active Containment:** Wazuh Manager & Agent `v4.14.11`, custom XML decoders/rules, Wazuh Active Response (`firewall-drop` / `iptables`)
- **SOAR & Case Management:** Shuffle SOAR, DFIR-IRIS *(Planned — Block 5)*
- **Offensive Testing:** Kali Linux, `curl`, browser DevTools
- **Documentation & Diagrams:** Markdown, `draw.io`

## Detection Logic
- **Mode Progression:** Deployed ModSecurity first in `DetectionOnly` to verify telemetry visibility without breaking traffic, then switched `SecRuleEngine On` to enforce blocking at an inbound anomaly score threshold of **5**.
- **Telemetry Format:** Enabled `SecAuditLogFormat JSON` (`SecAuditEngine RelevantOnly`) in `/var/log/modsec_audit.log` so downstream SIEM ingestion parses rule IDs (`941xxx` XSS, `942xxx` SQLi, `931xxx` RFI/SSRF), client IPs, and payloads cleanly.
- **Closed-Loop Response (Block 4):** Custom Wazuh decoders extract `client_ip` into `srcip`, correlate repeated web attacks across rule thresholds, and dispatch `firewall-drop` commands back to `Target_Ubuntu` to block offending IPs at Layer 3 (`iptables`) while keeping `192.168.50.1` allowlisted.

## Demo
- **Block 1 (`lab-notes/block1.md`):** Isolated `VMnet2` network setup, DVHRA container deployment, and baseline unauthenticated exploitation (`SQLi`, `XSS`, `SSRF`).
- **Block 2 (`lab-notes/block2.md`):** Loopback isolation (`127.0.0.1:8085`), Nginx reverse proxy on `:80`, ModSecurity `DetectionOnly` vs. `On` enforcement (`403 Forbidden` evidence in `evidence/`).
- **Block 3 (`lab-notes/block3.md`):** Wazuh Manager (`192.168.50.30`) and Wazuh Agent (`v4.14.11`) deployment, real-time ModSecurity JSON ingestion over `TCP 1514`, and `archives.json` telemetry verification.
- **Block 4 *(In Progress)*:** Custom XML decoders (`local_decoder.xml`), multi
