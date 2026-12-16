# Block 3 — Wazuh SIEM Deployment & Real-Time Telemetry Ingestion

## Objective
Deploy the Wazuh SIEM stack (`v4.14.11`) on `Wazuh_Manager` (`192.168.50.30`), enroll `Target_Ubuntu` (`192.168.50.20`) as a monitored endpoint agent, and stream real-time ModSecurity JSON audit logs over `TCP 1514` to establish centralized visibility prior to custom detection engineering.

## Architecture Changes
1. **Wazuh SIEM Stack Deployment:** Installed Wazuh Manager, Indexer, and Dashboard (`v4.14.11`) on `Wazuh_Manager` (`192.168.50.30`), listening on `TCP 1514` (agent telemetry), `TCP 1515` (enrollment), and `HTTPS :443` (Dashboard UI accessed from the analyst host at `192.168.50.1`).
2. **Endpoint Agent Enrollment:** Installed `wazuh-agent` (`v4.14.11`) on `Target_Ubuntu` (`192.168.50.20`) and registered it with `Wazuh_Manager` as agent `target_ubuntu` (`ID: 001`).
3. **JSON Log Collection & Raw Archiving:** Configured `<localfile>` (`<log_format>json</log_format>`) in `/var/ossec/etc/ossec.conf` on `Target_Ubuntu` to tail `/var/log/modsec_audit.log` in real time, and enabled `<logall_json>yes</logall_json>` on `Wazuh_Manager` to archive all ingested events into `/var/ossec/logs/archives/archives.json`.
4. **Architecture Documentation:** Added the 4-host closed-loop telemetry and response diagram (`diagrams/analysi-architecture.drawio.Block4.png`).

## Test Results
- **Agent Connectivity & Log Streaming:** Confirmed `target_ubuntu` (`ID: 001`) reported `Active` status via `agent_control -l`, and verified ModSecurity JSON events triggered from Kali (`192.168.50.10`) streamed in real time into `/var/ossec/logs/archives/archives.json`.
- **Baseline Rule Evaluation (`wazuh-logtest`):** Verified that Wazuh's built-in `json` decoder parses incoming ModSecurity logs, but without custom decoders/rules they fall back to generic **Rule `1002`** (Level 2 — below the Level 3 Dashboard alert threshold) and retain `transaction.client_ip` instead of `srcip` (addressed in Block 4).
- **Baseline Noise Identification:** Confirmed direct IP requests to `http://192.168.50.20` log OWASP CRS `920350` (*Host header is a numeric IP address*) warnings in `modsec_audit.log`, queued for Level 0 suppression in Block 4.

## Evidence
- [Active Agent Status in Wazuh Dashboard](../evidence/block3-active-agent.png)
- [Real-Time ModSecurity JSON Ingestion](../evidence/block3-archives-json.png)
- [Baseline `wazuh-logtest` Evaluation](../evidence/block3-logtest-baseline.png)
