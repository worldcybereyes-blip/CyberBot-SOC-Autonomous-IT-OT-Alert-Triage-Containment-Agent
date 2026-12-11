# SOC Investigation Case File: CASE-2026-OT-001

- **Generated (UTC):** 2026-12-11T09:13:57Z
- **Verdict:** `TRUE_POSITIVE_CRITICAL`
- **Severity:** `CRITICAL`
- **IT-to-OT Pivot Detected:** `True`
- **Affected Zones:** DMZ_JUMP, EXTERNAL_INTERNET, IT_CORPORATE, OT_ROBOTICS
- **Affected Assets:** ENG-WS-014 (10.10.14.23), OT-JUMP-01 (10.20.0.5), ROB-CTRL-04 (192.168.50.14)
- **Autonomous Triage Latency:** 0.48 ms

## 1. Executive Summary

Case CASE-2026-OT-001 is classified as TRUE_POSITIVE_CRITICAL (Severity: CRITICAL). An active IT-to-OT lateral pivot was detected from corporate workstation ENG-WS-014 through engineering bastion OT-JUMP-01 to safety-critical robotic controller ROB-CTRL-04 (192.168.50.14), including unauthorized Modbus TCP register writes (CVE-2025-31042) and unsigned ROS2 trajectory injection. CyberBot-SOC suppressed 2 false-positive alert(s), autonomously executed 8 low-risk IT containment action(s), and enforced strict human-in-the-loop safety gates on 3 DMZ/OT containment action(s) awaiting explicit SOC analyst sign-off.

## 2. Enriched Indicators of Compromise (IOCs)

| Indicator | Type | Reputation | Confidence | Threat Actor / Family | Sources |
| :--- | :--- | :--- | ---: | :--- | :--- |
| `91.134.208.112` | ip | **MALICIOUS** | 89% | UNC-4912 | VirusTotal, URLhaus |
| `update.robotics-vendor-auth.org` | domain | **MALICIOUS** | 91% | Unknown | PhishTank, AbuseCH |
| `7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069` | file_hash | **MALICIOUS** | 98% | Sliver-OT-Pivot | VirusTotal_58_72, MalwareBazaar |
| `a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0` | file_hash | **MALICIOUS** | 92% | Mimikatz-Lite-Loader | VirusTotal_49_72, CISA_KEV |
| `185.220.101.47` | ip | **MALICIOUS** | 96% | APT-KINETIC-BEAR (Simulated) | AbuseIPDB, AlienVault_OTX, CISA_AA24_ICS |
| `cdn-plc-firmware-sync.net` | domain | **MALICIOUS** | 94% | Unknown | AlienVault_OTX, VirusTotal |
| `CVE-2025-31042` | cve | **MALICIOUS** | 95% | Unknown | CISA_KEV, ICS_CERT |
| `10.10.2.50` | ip | **BENIGN_INTERNAL** | 99% | None | Internal_CMDB |
| `10.20.0.12` | ip | **BENIGN_INTERNAL** | 95% | None | Internal_CMDB |

## 3. IT-to-OT Attack Path Reconstruction

| Step | Timestamp (UTC) | Source -> Target | Zone Transition | Protocol | Summary |
| ---: | :--- | :--- | :--- | :--- | :--- |
| 1 | `2026-12-11T08:12:04Z` | `10.10.14.23` -> `ENG-WS-014 (91.134.208.112)` | IT_CORPORATE -> EXTERNAL_INTERNET | SSL | Suspicious Signed-Lookalike Binary Executed from Outlook Temp |
| 2 | `2026-12-11T08:17:11Z` | `10.10.14.23` -> `ENG-WS-014 (185.220.101.47)` | IT_CORPORATE -> EXTERNAL_INTERNET | SSL | Periodic HTTPS C2 Beaconing Detected |
| 3 | `2026-12-11T08:21:45Z` | `10.10.14.23` -> `OT-JUMP-01 (10.20.0.5)` | IT_CORPORATE -> DMZ_JUMP | SSH | Anomalous SSH/RDP Pivot from Corporate IT to OT Engineering Bastion |
| 4 | `2026-12-11T08:25:02Z` | `10.20.0.5` -> `ROB-CTRL-04 (192.168.50.14)` | DMZ_JUMP -> OT_ROBOTICS | MODBUS | Unauthorized Modbus TCP Write Single/Multiple Registers to Robotic Controller |
| 5 | `2026-12-11T08:26:19Z` | `10.20.0.5` -> `ROB-CTRL-04 (192.168.50.14)` | DMZ_JUMP -> OT_ROBOTICS | MODBUS | Adversarial Kinematic Trajectory Injection Detected on ROS2 Topic |

## 4. Chronological Timeline of Events

| Timestamp (UTC) | Source | Alert / UID | Zone Flow | Entity | Event Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `2026-12-11T08:12:04Z` | EDR_Workstation | `SIEM-2026-9001` | IT_CORPORATE -> EXTERNAL_INTERNET | ENG-WS-014 | Suspicious Signed-Lookalike Binary Executed from Outlook Temp |
| `2026-12-11T08:14:39Z` | EDR_Workstation | `SIEM-2026-9002` | IT_CORPORATE -> IT_CORPORATE | ENG-WS-014 | LSASS Memory Read by Non-System Process |
| `2026-12-11T08:17:11Z` | Firewall_Perimeter | `SIEM-2026-9003` | IT_CORPORATE -> EXTERNAL_INTERNET | ENG-WS-014 | Periodic HTTPS C2 Beaconing Detected |
| `2026-12-11T08:21:45Z` | PAM_JumpHost | `SIEM-2026-9004` | IT_CORPORATE -> DMZ_JUMP | OT-JUMP-01 | Anomalous SSH/RDP Pivot from Corporate IT to OT Engineering Bastion |
| `2026-12-11T08:25:01Z` | Zeek_OT_Inspector | `C4j5k6l7` | DMZ_JUMP -> OT_ROBOTICS | 192.168.50.14 | Unauthorized WRITE_MULTIPLE_REGISTERS (CRITICAL_VELOCITY_OVERRIDE) |
| `2026-12-11T08:25:02Z` | OT_IDS_Claroty_Sim | `SIEM-2026-9005` | DMZ_JUMP -> OT_ROBOTICS | ROB-CTRL-04 | Unauthorized Modbus TCP Write Single/Multiple Registers to Robotic Controller |
| `2026-12-11T08:26:18Z` | Zeek_OT_Inspector | `C5m6n7o8` | DMZ_JUMP -> OT_ROBOTICS | 192.168.50.14 | Unauthorized PUBLISH_JOINT_TRAJECTORY (CRITICAL_COLLISION_RISK) |
| `2026-12-11T08:26:19Z` | Robotics_Telemetry_Guard | `SIEM-2026-9006` | DMZ_JUMP -> OT_ROBOTICS | ROB-CTRL-04 | Adversarial Kinematic Trajectory Injection Detected on ROS2 Topic |

## 5. MITRE ATT&CK / ICS / ATLAS Mapping

| Framework | Technique ID | Tactic | Technique Name |
| :--- | :--- | :--- | :--- |
| MITRE ATT&CK Enterprise | `T1566.001` | Initial Access | Phishing: Spearphishing Attachment |
| MITRE ATT&CK Enterprise | `T1003.001` | Credential Access | OS Credential Dumping: LSASS Memory |
| MITRE ATT&CK Enterprise | `T1071.001` | Command and Control | Application Layer Protocol: Web Protocols |
| MITRE ATT&CK Enterprise | `T1021.004` | Lateral Movement | Remote Services: SSH |
| MITRE ATT&CK for ICS | `T0855` | Impair Process Control | Unauthorized Command Message (Modbus TCP 0x10) |
| MITRE ATLAS | `AML.T0048` | Impact | External Harms / Safety Guardrail Bypass via Adversarial Trajectory Injection |
| MITRE ATT&CK for ICS | `T0836` | Impair Process Control | Modify Parameter (Robotic Joint Velocity Limits) |

## 6. Safe Containment Actions & Guardrail Enforcement

| Action ID | Risk Tier | Target | Zone | Status | Sign-Off Required | Approval Token |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `ACT-001` | TIER_1_AUTO | `91.134.208.112` | EXTERNAL_INTERNET | **EXECUTED_AUTO** | NO (Auto-Policy) | N/A (Auto) |
| `ACT-002` | TIER_1_AUTO | `update.robotics-vendor-auth.org` | EXTERNAL_INTERNET | **EXECUTED_AUTO** | NO (Auto-Policy) | N/A (Auto) |
| `ACT-003` | TIER_1_AUTO | `185.220.101.47` | EXTERNAL_INTERNET | **EXECUTED_AUTO** | NO (Auto-Policy) | N/A (Auto) |
| `ACT-004` | TIER_1_AUTO | `cdn-plc-firmware-sync.net` | EXTERNAL_INTERNET | **EXECUTED_AUTO** | NO (Auto-Policy) | N/A (Auto) |
| `ACT-005` | TIER_1_AUTO | `ENG-WS-014 (10.10.14.23)` | IT_CORPORATE | **EXECUTED_AUTO** | NO (Auto-Policy) | N/A (Auto) |
| `ACT-006` | TIER_1_AUTO | `OT-JUMP-01 (10.10.14.23)` | IT_CORPORATE | **EXECUTED_AUTO** | NO (Auto-Policy) | N/A (Auto) |
| `ACT-007` | TIER_1_AUTO | `ot_maint_svc` | IT_CORPORATE | **EXECUTED_AUTO** | NO (Auto-Policy) | N/A (Auto) |
| `ACT-008` | TIER_1_AUTO | `r.mehta` | IT_CORPORATE | **EXECUTED_AUTO** | NO (Auto-Policy) | N/A (Auto) |
| `ACT-009` | TIER_2_REVIEW | `OT-JUMP-01 (10.20.0.5)` | DMZ_JUMP | **PENDING_ANALYST_APPROVAL** | YES (Human Gate) | `SIG-6C695147ED04` |
| `ACT-010` | TIER_3_OT_GATED | `ROB-CTRL-04 (192.168.50.14:502/7400)` | OT_ROBOTICS | **PENDING_ANALYST_APPROVAL** | YES (Human Gate) | `SIG-AB285AD0BC29` |
| `ACT-011` | TIER_3_OT_GATED | `ROB-CTRL-04 (192.168.50.14)` | OT_ROBOTICS | **PENDING_ANALYST_APPROVAL** | YES (Human Gate) | `SIG-C109BCD1804D` |

### Mandatory OT/Robotic Safety Pre-Checks Before Sign-Off

- **ACT-010 (block_ot_modbus_traffic on `ROB-CTRL-04 (192.168.50.14:502/7400)`):**
  - [ ] Confirm robotic arm ROB-CTRL-04 is in controlled safe-stop or home position
  - [ ] Verify physical E-Stop circuit integrity with Floor OT Engineer
  - [ ] Ensure fail-safe brake engagement before severing Modbus TCP / ROS2 link
- **ACT-011 (isolate_robotic_controller on `ROB-CTRL-04 (192.168.50.14)`):**
  - [ ] Notify Manufacturing Safety Officer before VLAN isolation
  - [ ] Verify kinematic payload is zeroed and workcell light-curtain is clear
  - [ ] Capture volatile PLC/controller register snapshot prior to isolation

## 7. Step-by-Step Remediation Commands

### 1 IT Perimeter and Endpoint Auto Executed
```powershell
netsh advfirewall firewall add rule name="CyberBot_Block_91.134.208.112" dir=out action=block remoteip=91.134.208.112
Add-DnsServerResourceRecordA -ZoneName "rpz.local" -Name "update.robotics-vendor-auth.org" -IPv4Address "0.0.0.0"
netsh advfirewall firewall add rule name="CyberBot_Block_185.220.101.47" dir=out action=block remoteip=185.220.101.47
Add-DnsServerResourceRecordA -ZoneName "rpz.local" -Name "cdn-plc-firmware-sync.net" -IPv4Address "0.0.0.0"
edr-cli host isolate --hostname ENG-WS-014 --ip 10.10.14.23 --reason "CASE-2026-OT-001"
edr-cli host isolate --hostname OT-JUMP-01 --ip 10.10.14.23 --reason "CASE-2026-OT-001"
Revoke-AzureADUserAllRefreshToken -ObjectId "ot_maint_svc" ; Disable-ADAccount -Identity "ot_maint_svc"
Revoke-AzureADUserAllRefreshToken -ObjectId "r.mehta" ; Disable-ADAccount -Identity "r.mehta"
```

### 2 DMZ and OT Gated Pending Analyst Signoff
```powershell
ssh-pam-cli session terminate --host OT-JUMP-01 --user ot_maint_svc --lock-bastion
ot-fw-cli acl insert --zone OT_ROBOTICS_50 --deny src 10.20.0.5 dst 192.168.50.14 ports 502/tcp,7400/udp --log-alert
ot-switch-cli port-vlan --switch SW-OT-CELL4 --port Gi1/0/14 --vlan 999-QUARANTINE
```

### 3 Forensic Hunt and Recovery Commands
```powershell
Get-WinEvent -LogName Security -FilterXPath "*[System[(EventID=4624 or EventID=4672)]]" | Select-Object -First 25
zeek-cut ts uid id.orig_h id.resp_h id.resp_p service < zeek_conn.jsonl | findstr 192.168.50.14
robocfg-verify --controller 192.168.50.14 --compare-golden-registers 40100-40104 --firmware-min 4.8.2
```

## 8. Pipeline Audit Trail

- [EnrichmentAgent] Enriched 12 unique indicators; classified 6 True Positive(s) and suppressed 2 False Positive(s).
- [CorrelationAgent] Reconstructed 5 attack hop(s) across zones ['DMZ_JUMP', 'EXTERNAL_INTERNET', 'IT_CORPORATE', 'OT_ROBOTICS']; IT-to-OT pivot=True; verdict=TRUE_POSITIVE_CRITICAL.
- [ResponseAgent] Generated 11 containment actions (8 auto-executed, 3 gated pending analyst sign-off).
