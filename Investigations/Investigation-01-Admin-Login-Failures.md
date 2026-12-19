Investigation 01 – Repeated Administrator Login Failures

1. Project Overview

**Project:** SOC Monitoring and Detection Engineering  
**Investigation:** Repeated Administrator Login Failures  
**Tool Used:** Splunk Enterprise  
**Data Source:** Instructor-provided SOC event dataset  
**Splunk Index:** `main`  
**Investigation Period:** September 14–16, 2026

2. Objective

To investigate repeated failed login attempts targeting the Administrator account, identify the source IP addresses, analyse related authentication activity, and determine whether the observed behaviour requires further security investigation.

3. Investigation Details

The investigation focused on Windows failed authentication events (Event ID 4625).

The analysis identified two source IP addresses responsible for failed Administrator login attempts.

### Failed Login Results

| Source IP Address | Failed Login Events |
|---|---:|
| `10.10.20.21` | 12 |
| `10.10.30.3` | 18 |
| **Total** | **30** |

**Reported failure reason:** Bad Password

**Observed activity period:** September 14–16, 2026.

These results indicate repeated authentication failures against the Administrator account from two different source IP addresses.

4. Splunk Query – Failed Login Analysis

```spl
index=main
| search event_type="4625_failed" user="Administrator"
| stats count by src_ip
| sort - count
```

**Purpose:**

This query identifies the source IP addresses associated with failed Administrator login attempts and calculates the number of failures from each IP address.

Hourly Failed Login Analysis

```spl
index=main
| search event_type="4625_failed" user="Administrator"
| bin _time span=1h
| stats count by _time, src_ip
| sort _time
```

**Purpose:**

This query groups failed login attempts into hourly intervals to examine the timing and frequency of authentication failures.

5. Additional Analysis – Successful Login Activity

After identifying the failed login attempts, successful authentication events were examined to understand whether the same source IP addresses were associated with other account activity.

Successful Login Analysis

```spl
index=main
| search "4624"
| stats count by user, src_ip
| sort - count
```

**Purpose:**

Identifies successful login activity by user account and source IP address.

The analysis showed successful login activity involving the following accounts:

- `rahul.k`
- `meera.p`
- `svc_backup`

Both source IP addresses identified in the failed login investigation also appeared in successful login records involving other accounts.

Successful Login Timeline

```spl
index=main
| search "4624"
| search src_ip="10.10.30.3" OR src_ip="10.10.20.21"
| stats earliest(_time) as first_login latest(_time) as last_login count by user, src_ip
| convert ctime(first_login) ctime(last_login)
```

**Purpose:**

Examines the first and last successful login times and the number of successful login events for the selected source IP addresses.

This analysis helps establish whether the source IP addresses were involved in additional authentication activity during the investigation period.

6. Initial Findings

The investigation identified the following observations:

- A total of 30 failed Administrator login events were recorded.
- Two source IP addresses were identified.
- `10.10.20.21` generated 12 failed login events.
- `10.10.30.3` generated 18 failed login events.
- The reported failure reason was Bad Password.
- Both source IP addresses also appeared in successful login activity involving other accounts.
- Further investigation is required to determine whether the observed authentication activity was legitimate or suspicious.

7. Security Assessment

Repeated failed authentication attempts against an Administrator account may indicate suspicious login activity, password-related issues, or possible password-guessing behaviour.

The presence of successful login activity from the same source IP addresses involving other accounts makes further investigation important.

However, the available evidence does not independently confirm a brute-force attack, unauthorised access, or successful account compromise.

**Assessment:** Suspicious authentication activity requiring further investigation.

8. Recommended Investigation Steps

1. Identify the hostnames associated with both source IP addresses.
2. Examine the detailed failed login event records.
3. Verify the reported authentication failure reason.
4. Check whether any successful Administrator login occurred.
5. Correlate failed and successful login timestamps.
6. Determine whether the source IP addresses belong to authorised systems.
7. Investigate the activity of the associated user accounts.
8. Review additional authentication events for unusual patterns.

9. Conclusion

This investigation identified 30 failed Administrator login events originating from two source IP addresses during September 14–16, 2026.

The analysis also identified successful login activity involving other accounts from both source IP addresses.

The observed behaviour requires further examination to establish whether the activity resulted from legitimate authentication issues or potentially suspicious login attempts.

**Investigation Status:** Initial analysis completed – further investigation pending.

10. Tools and Technologies Used

- Splunk Enterprise
- SPL (Search Processing Language)
- Windows Security Event Logs
- Event ID 4625 – Failed Logon
- Event ID 4624 – Successful Logon

11. Skills Demonstrated

- SIEM Monitoring and Log Analysis
- Failed Login Investigation
- Successful Authentication Analysis
- Source IP Investigation
- Authentication Event Correlation
- Security Incident Documentation
- Basic Incident Response Analysis
