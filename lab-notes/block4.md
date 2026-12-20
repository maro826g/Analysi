# Block 4 — Custom Decoder, Detection Rules & Automatic Containment

## Objective
After Block 3, ModSecurity events reached Wazuh but never became alerts: they fell back to the generic rule `1002` (level 2), below the level 3 alert threshold. In this block I extract the attacker IP from the JSON log, write rules that recognize web attacks, and block an IP that keeps attacking using Wazuh Active Response (`firewall-drop`).

## Architecture Changes
1. **Custom decoder.** Added a child decoder under `json` in `/var/ossec/etc/decoders/local_decoder.xml` that copies `transaction.client_ip` into `srcip`. Wazuh's `firewall-drop` and the `<same_source_ip />` correlation both need `srcip`. A second child keeps the normal JSON field extraction, so all `transaction.*` fields still work.
2. **Detection rules** in `/var/ossec/etc/rules/local_rules.xml`:

   | Rule | Level | Matches | Purpose |
   | :--- | :--- | :--- | :--- |
   | `100500` | 0 | Any ModSecurity JSON event | Silent base rule. Normal `200 OK` traffic and the CRS `920350` numeric-Host noise stop here |
   | `100505` | 7 | CRS rule `949110` (anomaly threshold exceeded) | Catches every attack the CRS flags, including scanners (`913xxx`) |
   | `100510` | 7 | `942xxx` | SQL injection label |
   | `100511` | 7 | `941xxx` | XSS label |
   | `100512` | 7 | `931xxx` | RFI/SSRF label |
   | `100501` | 6 | A `403` that is not a CRS block | Alert only. No attack tag, so it can never trigger a ban |
   | `100502` | 12 | 3 tagged attacks from one IP in 30 s | Burst rule that drives the block |

   - I matched `949110` instead of a fixed range of CRS IDs, because a range would miss scanners and protocol attacks.
   - The `modsec_attack` tag is repeated on every attack rule, since Wazuh does not pass group tags from a parent rule to its children and the burst rule counts that tag.
3. **Allowlist and Active Response** in the manager's `/var/ossec/etc/ossec.conf` (backup at `ossec.conf.bak`). I reused the existing `firewall-drop` command and added:
   ```xml
   <!-- inside <global> -->
   <white_list>192.168.50.1</white_list>
   <white_list>192.168.50.30</white_list>

   <active-response>
     <command>firewall-drop</command>
     <location>local</location>
     <rules_id>100502</rules_id>
     <timeout>120</timeout>
   </active-response>
   ```
   `firewall-drop` runs on the agent that sent the event (`Target_Ubuntu`). It adds an `iptables` DROP for the source IP and removes it after 120 seconds. I allowlisted the Windows host so my browser can't lock me out, and the manager so a spoofed event can't cut the agent's connection.
4. **Files:** `configs/wazuh/local_decoder.xml`, `configs/wazuh/local_rules.xml`, `configs/wazuh/active-response.xml`, and the log sample `tests/samples/sqli-blocked.json`.

## Test Results
- **`wazuh-logtest`:** the sample `sqli-blocked.json` now decodes with `srcip: 192.168.50.1`, and Phase 3 moved from rule `1002` (level 2) to `100510` (level 7, groups `web_attack`, `modsec_attack`, `sqli`, MITRE `T1190`).
- **Browser burst from Windows (`192.168.50.1`):** five `100510`, two `100511` and one `100502` (level 12) in the dashboard under `rule.groups: web_attack`.
- **`curl` suite from Kali (`192.168.50.10`):** a normal request returned `200` and produced zero alerts. Four SQLi requests, an XSS request and a `sqlmap/1.7.2` user-agent request all returned `403`. They produced three `100510`, one `100505` and two `100502`, all with `data.srcip: 192.168.50.10`.
- **Scanner detection:** the `sqlmap` request matched `REQUEST-913-SCANNER-DETECTION.conf` and was labeled by the catch-all `100505`. A fixed `93x`/`94x` range would have missed it.
- **SSRF the CRS catches:** `profileUrl=http://127.0.0.1/internal` from Windows was blocked by CRS `931` and raised `100512`.
- **Active Response:** five SQLi requests one second apart from Kali returned `403`, `403`, `403`, `403`, then `000` (timeout). On the target, `iptables -L INPUT -n` showed `DROP 0 -- 192.168.50.10 0.0.0.0/0`. After 120 seconds the rule was removed automatically and Kali could reach the app again.
- **Allowlist:** TODO: add the result of a 3-hit burst from Windows (SSH and HTTP should stay open).

## Problems and Fixes
- I first pasted the `<active-response>` block inside the stock commented-out template in `ossec.conf`, so it would never have loaded. I noticed on review and moved it outside the comment before restarting.
- `grep modsec_audit.log archives.json` matched Wazuh's own `sudo` events from journald. I fixed it by filtering with `grep -v '"location":"journald"'`.
- Built-in rule `31333` ("ModSecurity rejected a query", level 7) also fires from the Nginx error log for the same attacks. I filter the dashboard on `rule.groups: web_attack` to see only my rules.
- The dashboard auto-refresh is paused by default, so new alerts only appear after a manual refresh.
- To unblock an IP manually, use `sudo iptables -D INPUT -s 192.168.50.10 -j DROP`. `iptables -F INPUT` would wipe unrelated rules.

## Limitations
- **SSRF coverage is CRS only.** I saw `127.0.0.1` get caught, but the `localhost` form got past it in Block 2. I chose not to write custom rules for it here.
- **No IDOR detection.** Enumerating profiles looks like normal `200` requests, and nothing in this lab counts them.
- **Probes below the CRS anomaly score of 5 produce no alert.** Only requests that exceed the threshold (`949110`) do.
- **The block takes about a second to land.** In my test the fourth request still got through before the fifth timed out.
- **`firewall-drop` blocks every protocol from the IP**, including SSH, not only HTTP. On a shared NAT it would cut off everyone behind that address.
- **Rule `100501` (app-level `403`) is loaded but not tested.**
- IP-based blocking can be bypassed by changing address, and spoofed addresses defeat it.
- The audit log stores full request headers, including cookies.

## Evidence
- [Decoder: `srcip` in `wazuh-logtest` Phase 2](../evidence/block4-logtest-srcip.png)
- [Rule `100510` matched in `wazuh-logtest` Phase 3](../evidence/block4-logtest-rule-100510.png)
- [Dashboard alerts from the Windows browser burst](../evidence/block4-dashboard-windows-burst.png)
- [Kali `curl` suite output](../evidence/block4-kali-curl-suite.png)
- [Scanner alert `100505` (CRS 913, `sqlmap` user agent)](../evidence/block4-scanner-100505.png)
- [SSRF alert `100512` (CRS 931)](../evidence/block4-ssrf-100512.png)
- [Active Response test: `403` x4 then timeout](../evidence/block4-ar-kali-curl.png)
- [`iptables` DROP on the target](../evidence/block4-iptables-drop.png)
- [`iptables` after the automatic unban](../evidence/block4-iptables-unban.png)
- [Active Response log, `add` and `delete` lines](../evidence/block4-active-responses-log.png) (TODO: capture)
- [Dashboard block and unblock alerts, `rule.id: (651 OR 652)`](../evidence/block4-dashboard-651-652.png) (TODO: capture)
- [Allowlisted Windows host stays reachable during a burst](../evidence/block4-windows-allowlist.png) (TODO: capture)
