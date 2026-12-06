# Block 1 — Isolated Network Foundation & Baseline Target Deployment

## Objective
Build an isolated host-only lab network (`VMnet2`, `192.168.50.0/24`) in VMware Workstation and deploy **DVHRA** on `Target_Ubuntu` (`192.168.50.20`) without any WAF protection to establish baseline attack visibility.

## Steps Completed
1. Configured dual network adapters on both **Kali Linux** (`192.168.50.10`) and **Target_Ubuntu** (`192.168.50.20`): `VMnet2` (Host-Only) for isolated lab traffic and `NAT` for package updates.
2. Built and ran the `dvhra:vuln` Docker container exposing port `8085`.
3. Verified baseline vulnerability reachability (`SQLi`, `Reflected XSS`, and `SSRF`) directly against `http://192.168.50.20:8085` prior to deploying defensive controls.
