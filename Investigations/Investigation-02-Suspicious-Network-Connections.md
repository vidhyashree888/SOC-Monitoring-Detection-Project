# Investigation 02 – Suspicious Network Activity and Possible Credential Theft

## 1. Executive Summary

**Investigation ID:** 02  
**Hostname:** FIN-LT-014  
**Username:** anita.s  
**Source IP:** 10.10.20.14  
**Date:** 15 September 2026  
**Severity:** High – Requires further investigation  
**Log Sources:** Sysmon, Suricata, Web Proxy

This investigation identified suspicious activity involving a Microsoft Word document, hidden PowerShell execution, possible LSASS memory dumping, registry modification, scheduled task creation and unusual HTTPS requests.

The combined evidence is consistent with a possible endpoint compromise. However, successful credential theft and data exfiltration have not been conclusively established.

## 2. Key Findings

| Finding | Evidence |
|---|---|
| Suspicious document | `Invoice_September.docm` |
| Hidden PowerShell | Encoded PowerShell execution |
| Script creation | `invoice_update.ps1` |
| Possible credential dumping | Command targeting `lsass.exe` |
| Dump file | `C:\ProgramData\lsass.dmp` |
| Possible persistence | Registry Run key modification |
| Scheduled task | `OneDriveTelemetry` |
| Possible data collection | `finance_archive.zip` |
| Security alerts | Suricata credential-theft and possible exfiltration alerts |

## 3. Incident Timeline

Times below are taken from timestamps embedded in raw events (UTC).

| Time (UTC) | Activity |
|---|---|
| 07:26 | Word opened `Invoice_September.docm` |
| 07:27 | `invoice_update.ps1` created |
| 07:28 | Hidden encoded PowerShell launched |
| 07:29 | Network connection to `203.0.113.77:443` |
| 07:35 | Registry Run key modified |
| 07:39 | `OneDriveTelemetry` scheduled task created |
| 07:42–07:50 | User, domain and network discovery commands executed |
| 07:55 | LSASS memory dump command recorded |
| 07:56 | `lsass.dmp` file creation recorded |
| 07:57 | Suricata credential-theft alert |
| 08:42 | `finance_archive.zip` created |
| 08:47 | HTTPS POST request and possible exfiltration alert |

**Timestamp note:** Splunk's displayed `_time` values differ from timestamps embedded in raw events. This discrepancy requires further validation.

## 4. Technical Evidence

### A. Suspicious PowerShell Execution

**Command observed:**

`powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand <REDACTED_BASE64>`

**Interpretation:**

- PowerShell ran without loading its profile.
- Its window was hidden.
- The command was encoded.
- Word appears to have launched PowerShell after opening a macro-enabled document.

This process chain is suspicious, although the logs do not independently prove that a Word macro caused the execution.

### B. Possible LSASS Memory Dumping

**Command observed:**

`rundll32.exe C:\ProgramData\dbghelp.dll,MiniDump lsass.exe C:\ProgramData\lsass.dmp`

**File creation recorded:**

`C:\ProgramData\lsass.dmp`

**Interpretation:**

The logs record an attempt to dump LSASS memory and subsequent creation of the expected dump-file path. LSASS manages Windows authentication, so its memory may contain sensitive authentication material. Successful credential extraction has not been verified.

### C. Registry Persistence

**Registry key:**

`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`

**Value name:** `OneDriveSync`

**Command:**

`powershell.exe -File C:\Users\anita.s\AppData\Local\Temp\invoice_update.ps1`

**Interpretation:**

A Run-key entry was configured to launch a PowerShell script when the user signs in. This is consistent with a possible persistence mechanism.

### D. Scheduled Task

**Task name:** `OneDriveTelemetry`

**Command:**

`powershell.exe -File C:\ProgramData\odtelemetry.ps1`

**Interpretation:**

A scheduled task was created to execute a PowerShell script. Its trigger, creator and execution history require further investigation.

### E. Possible Data Collection and Transfer

**File observed:**

`C:\Users\anita.s\AppData\Local\Temp\finance_archive.zip`

**HTTPS request details:**

- Method: POST
- Path: `/upload`
- Destination: `203.0.113.88`
- Domain: `sync-storage.example`
- Bytes sent: 315
- Bytes received: 11,822,000
- HTTP status: 200

**Interpretation:**

The archive creation and HTTPS request occurred close together. However, the logged bytes received exceed the bytes sent. The available evidence does not prove that the archive was uploaded.

## 5. Security Alerts

Suricata generated two distinct alert types:

- Potential credential theft / suspicious dump artifact.
- Large outbound POST / possible data exfiltration.

Each alert appeared three times in the search results. Repeated records should not automatically be counted as independent incidents.

## 6. MITRE ATT&CK Mapping

| Behaviour | Technique |
|---|---|
| Malicious Office document execution | T1204.002 – Malicious File |
| PowerShell execution | T1059.001 – PowerShell |
| LSASS memory dumping | T1003.001 – LSASS Memory |
| Registry Run key persistence | T1547.001 – Registry Run Keys / Startup Folder |
| Scheduled task creation | T1053.005 – Scheduled Task |
| System discovery | T1082 – System Information Discovery |
| Domain group discovery | T1069.002 – Domain Groups |
| Possible web-based exfiltration | T1041 – Requires further confirmation |

## 7. Indicators of Interest

| Indicator | Value |
|---|---|
| Host | `FIN-LT-014` |
| User | `anita.s` |
| Internal IP | `10.10.20.14` |
| Script | `invoice_update.ps1` |
| Dump file | `lsass.dmp` |
| Archive | `finance_archive.zip` |
| Registry value | `OneDriveSync` |
| Scheduled task | `OneDriveTelemetry` |

**Important:** Both `203.0.113.77` and `203.0.113.88` belong to the documentation-reserved TEST-NET-3 range. The `.example` domains are also reserved for examples. Treat these as simulated indicators, not verified real attacker infrastructure.

## 8. Recommended SOC Response

- Escalate the incident for further investigation.
- Preserve endpoint, Sysmon, proxy and security logs.
- Investigate the original email and Word document.
- Examine the PowerShell script and encoded command in a safe environment.
- Investigate the LSASS dump file and possible credential exposure.
- Review the registry Run entry and scheduled task.
- Determine which files were included in the Finance archive.
- Review network records to establish whether data was actually transferred.
- Reset potentially exposed credentials and review related account activity if compromise is confirmed.

## 9. Final Assessment

The collected logs show a suspicious sequence of activity on `FIN-LT-014` involving Office document execution, hidden PowerShell, possible credential dumping, persistence mechanisms, file creation and unusual network communication.

**Assessment:** High-priority suspected endpoint compromise requiring further investigation.

Successful credential theft, lateral movement and data exfiltration have not been conclusively established from the available evidence.

## 10. Tools Used

- Splunk Enterprise
- SPL (Search Processing Language)
- Sysmon logs
- Suricata alerts
- Web Proxy logs
- MITRE ATT&CK Framework
