# Analysi — Purple Team Detection & Automated Incident Response Lab

> **Target Application:** [DVHRA (Damn Vulnerable HR App)]([https://github.com/maro826g/dvhra](https://github.com/maro826g/damn-vuln-app))

## Overview
**Analysi** is an isolated, multi-stage purple-team lab built on VMware Workstation (`VMnet2`) to simulate realistic web attacks against **DVHRA** (Spring Boot), enforce Web Application Firewall (WAF) controls with **Nginx + ModSecurity (OWASP CRS)**, centralize telemetry in **Wazuh SIEM**, and automate triage and case creation via **Shuffle SOAR** and **DFIR-IRIS**.

## Architecture
![Lab Architecture](docs/architecture.png)

- **Editable Diagram:** [`docs/architecture.drawio`](docs/architecture.drawio)

## Lab Setup
| Host / Component | Role | VMnet2 IP (`192.168.50.0/24`) | Status |
| :--- | :--- | :--- | :--- |
| **Kali Linux** | Attacker (`curl`, Burp Suite, `nmap`) | `192.168.50.10` | Active |
| **Target_Ubuntu (24.04)** | Nginx + ModSecurity `:80` → DVHRA `127.0.0.1:8085` | `192.168.50.20` | Active |
| **Wazuh Manager** | SIEM / Log Ingestion & Alerting | `192.168.50.30` | Planned (Block 3) |
| **Shuffle + DFIR-IRIS** | SOAR Playbooks & Case Management | `192.168.50.40` | Planned (Blocks 4–5) |

## Tools
- **Target & Containerization:** Ubuntu Server 24.04, Docker, Spring Boot (DVHRA)
- **Reverse Proxy & WAF:** Nginx `1.24.0`, `libmodsecurity3` (`v3.0.12`), OWASP CRS `v3.3.5`
- **Offensive Testing:** Kali Linux, `curl`, browser DevTools
- **Documentation & Diagrams:** Markdown, `draw.io`

## Detection Logic
- **Mode Progression:** Deployed ModSecurity first in `DetectionOnly` to verify telemetry visibility without breaking traffic, then switched `SecRuleEngine On` to enforce blocking at an inbound anomaly score threshold of **5**.
- **Telemetry Format:** Enabled `SecAuditLogFormat JSON` (`SecAuditEngine RelevantOnly`) in `/var/log/modsec_audit.log` so downstream SIEM ingestion parses rule IDs (`941xxx` XSS, `942xxx` SQLi, `931xxx` RFI/SSRF), client IPs, and payloads cleanly.

## Demo
- **Block 1 (`lab-notes/block1.md`):** Isolated `VMnet2` network setup, DVHRA container deployment, and baseline unauthenticated exploitation (`SQLi`, `XSS`, `SSRF`).
- **Block 2 (`lab-notes/block2.md`):** Loopback isolation (`127.0.0.1:8085`), Nginx reverse proxy on `:80`, ModSecurity `DetectionOnly` vs. `On` enforcement (`403 Forbidden` evidence in `evidence/`).

## Problems & Fixes
- **Direct-to-Origin WAF Bypass:** Exposing DVHRA on `0.0.0.0:8085` allowed attackers on `VMnet2` to hit port `8085` directly and bypass Nginx. **Fix:** Recreated the container bound strictly to `-p 127.0.0.1:8085:8085`.
- **Noisy Numeric-IP Alerts (`CRS 920350`):** Accessing the app via `http://192.168.50.20` triggers severity-4 protocol warnings (`Host header is a numeric IP address`) on every request. **Fix:** Documented as baseline noise to filter out during Block 3 SIEM rule tuning.

## Limitations
- **Loopback SSRF Variants:** OWASP CRS rule `931100` blocked `http://127.0.0.1:8085/admin` because it uses a numeric IPv4 literal, but hostname-based internal targets (such as `http://localhost:8085/admin`) bypass signature-based RFI/SSRF checks at Paranoia Level 1.
- **Plaintext HTTP:** Lab traffic currently runs over HTTP (`:80`) without TLS termination.
