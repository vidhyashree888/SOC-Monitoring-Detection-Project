SOC Monitoring & Detection Project

Project Overview

A hands-on Security Operations Center (SOC) project using Splunk Enterprise to investigate security logs, identify suspicious activities, analyse authentication events, and perform security investigations.

This project demonstrates practical SOC investigation skills using an instructor-provided security event dataset.

Objectives

- Investigate failed and successful login activities.
- Identify suspicious authentication patterns.
- Analyse network connections and destination IP addresses.
- Investigate suspicious PowerShell execution.
- Examine possible credential dumping and persistence activity.
- Analyse security alerts using Splunk.
- Map observed behaviours to the MITRE ATT&CK framework.

Tools & Technologies

- Splunk Enterprise
- SPL (Search Processing Language)
- Sysmon
- Suricata
- Windows Security Event Logs
- MITRE ATT&CK Framework

Investigations

### Investigation 01 – Administrator Login Failure Analysis

Objective: Investigate repeated failed Administrator login attempts and examine related successful login activity.

Key findings:
- Identified 30 failed Administrator login events.
- Identified two source IP addresses:
  - `10.10.20.21` – 12 failed attempts.
  - `10.10.30.3` – 18 failed attempts.
- Analysed successful login activity.
- Compared login activity across users and source IP addresses.
- Reviewed login timelines.

Outcome: Identified repeated authentication failures requiring further investigation.

### Investigation 02 – Suspicious Network Activity and Possible Credential Theft

Objective: Investigate suspicious endpoint activity involving PowerShell, network connections, possible credential dumping, and persistence mechanisms.

Affected endpoint: `FIN-LT-014`  
User: `anita.s`

Key findings:
- Investigated a suspicious macro-enabled Word document.
- Identified hidden encoded PowerShell execution.
- Analysed PowerShell network activity.
- Investigated a command targeting LSASS memory.
- Examined registry modifications and scheduled task creation.
- Reviewed file creation and Suricata security alerts.
- Investigated unusual HTTPS requests.

Outcome: Identified a suspicious sequence consistent with possible endpoint compromise. Successful credential theft and data exfiltration were not conclusively established.

Repository Structure

```text
SOC-Monitoring-Detection-Project/
│
├── Investigations/
│   ├── Investigation-01-Admin-Login-Failures.md
│   └── Investigation-02-Suspicious-Network-Connections.md
│
├── Screenshots/
│   ├── Investigation 01 evidence
│   └── Investigation 02 evidence
│
├── Splunk-Queries/
│   ├── investigation-01-failed-login-analysis.txt
│   └── investigation-02-network-analysis.txt
│
└── README.md
```

Skills Demonstrated

- Security Log Analysis
- SIEM Monitoring
- Splunk Search Processing Language (SPL)
- Authentication Event Investigation
- Network Traffic Analysis
- Suspicious Process Investigation
- IOC Analysis
- MITRE ATT&CK Mapping
- Security Incident Documentation
- Basic Incident Response

Important Investigation Notes

This project uses an instructor-provided dataset for learning and investigation purposes.

Some IP addresses and domains are reserved for documentation and examples. Findings are based on the available logs and should not be interpreted as confirmation of a real-world security breach.

Project Status

Two security investigations have been documented using Splunk Enterprise. Investigation queries, reports, and supporting screenshots are organised in this repository.

Author

Vidhyashree S

Aspiring SOC Analyst | Cybersecurity Enthusiast
