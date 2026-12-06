# Block 2 — Reverse Proxy & Web Application Firewall (Nginx + ModSecurity)

## Objective
Prevent direct-to-origin access to DVHRA (`:8085`) and route all external HTTP traffic (`:80`) through **Nginx** protected by **ModSecurity v3** and **OWASP CRS v3.3.5**.

## Architecture Changes
1. **Localhost Isolation:** Recreated the `dvhra` container with `-p 127.0.0.1:8085:8085` so external hosts on `VMnet2` receive `Connection refused` on port `8085`.
2. **Reverse Proxy & WAF:** Configured Nginx (`configs/nginx/dvhra.conf`) to inspect traffic with `/etc/nginx/modsec/main.conf` (`configs/modsecurity/main.conf`) before proxying to `http://127.0.0.1:8085`.
3. **JSON Audit Logging:** Enabled `SecAuditLogFormat JSON` with `SecAuditEngine RelevantOnly` writing to `/var/log/modsec_audit.log`.

## Test Results
- **Act 1 (`SecRuleEngine DetectionOnly`):** Payloads passed through to DVHRA while ModSecurity logged full JSON events with client IPs, URIs, and CRS rule matches.
- **Act 2 (`SecRuleEngine On`):**
  - **Reflected XSS (`/?jobApplication=<script>alert(1)</script>`):** Blocked (`403 Forbidden`, Anomaly Score **18**) via rules `941100`, `941110`, `941160`, and `949110`.
  - **SSRF (`POST /import-profile` with `profileUrl=http://127.0.0.1:8085/admin`):** Blocked (`403 Forbidden`, Anomaly Score **8**) via rule `931100` (URL parameter using IP address) and `949110`.
  - **SQLi (`/jobs/search?title=' or 1=1-- `):** Blocked (`403 Forbidden`, Anomaly Score **8**) via rule `942100` (libinjection SQLi) and `949110`.

## Evidence
- [`evidence/block2-403-forbidden.png`](../evidence/block2-403-forbidden.png)
- [`evidence/blocked-attacks.json`](../evidence/blocked-attacks.json)
