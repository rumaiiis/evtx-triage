# Synthetic Sample Data

All event data in this directory is **entirely synthetic** and was created for testing and demonstration purposes only.

## Contents

- `synthetic_events.json`: 26 normalised Windows event log entries representing a simulated multi-stage attack scenario.

## Scenario

The synthetic data simulates:

1. RDP brute force from 198.51.100.10 (5 failed logons followed by 1 success)
2. User account creation ("backdoor") and addition to Administrators group
3. Encoded PowerShell execution with base64 payloads
4. LSASS memory access via procdump
5. Certutil used for file download
6. New service installed for persistence
7. Lateral movement via RDP to DC-LAB-01
8. Net.exe and nltest domain enumeration
9. Windows Defender disabled
10. Security log cleared

## Data Provenance

- Hostnames: WS-PC-001, DC-LAB-01 (fictional lab machines)
- IP addresses: 198.51.100.x and 192.0.2.x (RFC 5737 documentation ranges)
- Usernames: testuser, labadmin, backdoor (fictional)
- No real organisational data, infrastructure, or personal information is included
