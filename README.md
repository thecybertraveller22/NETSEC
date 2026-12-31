# NetSec Toolkit

NetSec is a lab-focused network security toolkit that pairs a Flask backend with a simple frontend and a C-based scanner/attack utility. It can scan targets, run basic flood simulations, brute-force Telnet/SSH with a wordlist, audit Cisco IOS router configurations via Netmiko, and generate PDF reports of test sessions.

## Project layout (key files)
- [NetSec.py](NetSec.py): Flask API server; orchestrates scans, brute force, flood tests, Cisco IOS audits, secure-config push, and PDF session reports.
- [report_generator.py](report_generator.py): ReportLab-based PDF builder (used for per-session reports).
- [netsec_cli.c](netsec_cli.c): C scanner/attack tool; compile to `scanner_cli`.
- [index.html](index.html): Minimal web UI that calls the API.
- [passwords.txt](passwords.txt): Wordlist used for brute-force modes.
- [R1_Configuration_Analysis.txt](R1_Configuration_Analysis.txt): Sample router assessment and hardening guidance.

## Requirements
- Python 3.9+
- Flask, Flask-CORS, Netmiko, ReportLab (`pip install flask flask-cors netmiko reportlab`)
- GCC and libssh for building `scanner_cli` from `netsec_cli.c`
- Cisco IOS test device reachable via Telnet or SSH (for audit/remediation flows)

## Setup
1. Install Python dependencies:
   ```bash
   pip install flask flask-cors netmiko reportlab
   ```
2. Build the C tool:
   ```bash
   gcc -o scanner_cli netsec_cli.c -lpthread -lssh
   chmod +x scanner_cli
   ```
3. Prepare wordlist:
   - Ensure [passwords.txt](passwords.txt) exists in the project root.
4. Run the backend:
   ```bash
   python NetSec.py
   ```
   The server listens on `0.0.0.0:5000`. Open [index.html](index.html) in a browser to use the UI.

## API overview
- POST `/api/scan` – Port scan. Body: `{ "targetIP": "203.0.113.1" }`
- POST `/api/attack` – Flood simulation. Body: `{ "targetIP": "203.0.113.1", "attackType": "tcp|udp|icmp", "threads": 50, "duration": 15 }`
- POST `/api/brute` – Telnet/SSH brute force. Telnet: `{ "targetIP": "203.0.113.1", "attackType": "telnet" }`; SSH: add `"username"` and set `"attackType": "ssh"`.
- POST `/api/audit` – Cisco IOS config audit via Netmiko. Body: `{ "targetIP": "203.0.113.1", "protocol": "ssh|telnet", "username": "admin" (for SSH), "password": "login_pw", "enableSecret": "enable_pw" }`
- POST `/api/apply-secure-config` – Push hardening config. Body matches `/api/audit`; optional `"allowNetworks": ["203.0.113.0 0.0.0.255"]`.
- POST `/api/session-report` – Build PDF for current session; GET `/api/reports/<filename>` to download; GET `/api/reports/list` to list.
- POST `/api/session-reset` – Reset in-memory session log.

Session activities are written to [session_logs/](session_logs/); PDF reports are saved under [reports/](reports/).

## Running the CLI directly
Examples (requires `scanner_cli`):
```bash
sudo ./scanner_cli --target 203.0.113.1 --scan
sudo ./scanner_cli --target 203.0.113.1 --attack tcp --threads 50 --duration 15
sudo ./scanner_cli --target 203.0.113.1 --brute-ssh --user admin
sudo ./scanner_cli --target 203.0.113.1 --brute-telnet
```

## Router configuration steps (baseline hardening)
Below is a compact sequence for a Cisco IOS lab router (from [R1_Configuration_Analysis.txt](R1_Configuration_Analysis.txt)). Adjust addresses/secrets for your lab. Run in configuration mode:

```text
! Set minimum password length
security passwords min-length 8

! Limit VTY access to trusted networks
ip access-list standard VTY_ACCESS
  permit 203.0.113.0 0.0.0.255
  deny any
line vty 0 4
  access-class VTY_ACCESS in
  exec-timeout 15 0
  transport input ssh
exit

! Enforce idle timeouts on console/aux
line con 0
  exec-timeout 10 0
exit
line aux 0
  exec-timeout 10 0
exit

! Configure remote logging
logging 203.0.113.2
logging monitor informational
logging buffered 10000

! Configure NTP
clock timezone UTC 0
ntp server 203.0.113.2 prefer

! Enable SSH and disable Telnet
username admin secret StrongPassword123!
ip ssh version 2
line vty 0 4
  transport input ssh
exit

! (Optional) Harden SNMP when enabling it
no snmp-server community public ro
no snmp-server community private rw
snmp-server group SNMP_GROUP v3 auth
snmp-server user SNMP_USER SNMP_GROUP v3 auth sha SNMPAuth123 priv aes 128 SNMPPriv123

! Save configuration
write memory
```

## Testing checklist
- Run `/api/scan` against the lab router.
- Run `/api/audit` (SSH or Telnet) and confirm findings match the lab state.
- Apply secure config with `/api/apply-secure-config`, then rerun `/api/audit` to verify remediation.
- Generate a session PDF via `/api/session-report` and download from `/api/reports/<filename>`.

## Notes
- The backend prefixes C-tool commands with `sudo`; ensure your user can sudo without prompts or adjust `run_c_tool`.
- If ReportLab is missing, PDF generation endpoints will return an error; install it to enable reports.
- Keep secrets (enable passwords, wordlists) out of commits for public repositories.
