Investigation 01: Repeated Administrator Login Failures

1. Project Overview

Project: SOC Monitoring and Detection Engineering  
Investigation: Repeated Administrator Login Failures  
Tool Used: Splunk Enterprise  
Data Source: Instructor-provided SOC event dataset  
Index: `main`

2. Objective

To investigate repeated failed login attempts targeting the Administrator account, identify the source IP addresses, and examine related authentication activity.

3. Investigation Details

The investigation focused on Windows failed authentication events (Event ID 4625).

The analysis identified the following source IP addresses:

Source IP Address       Failed Login Events
10.10.20.21             12
10.10.30.3              18
Total                   30

Reported failure reason:Bad Password

Observed activity period:September 14–16, 2026.

4. Splunk Query – Failed Login Analysis

```spl
index=main
| search event_type="4625_failed" user="Administrator"
| stats count by src_ip
| sort - count
```

This query identifies the number of failed Administrator login attempts from each source IP address.

5. Additional Analysis

Both source IP addresses also appeared in successful login records involving other accounts, including:

- `rahul.k`
- `meera.p`
- `svc_backup`

This indicates that the source IP addresses were associated with other authentication activity during the investigated period.

6. Initial Findings

- Repeated failed login attempts targeted the Administrator account.
- Two source IP addresses were identified.
- The reported failure reason was Bad Password.
- Both source IPs also appeared in successful login activity involving other accounts.
- Further investigation is required to determine whether the activity was legitimate or suspicious.

7. Security Assessment

The repeated failed authentication attempts may indicate suspicious login activity or password-related issues.

However, the available evidence does not independently confirm a brute-force attack or a successful compromise.

8. Recommended Investigation Steps

1. Identify the hostnames associated with both source IP addresses.
2. Examine the detailed failed login event records.
3. Check whether any successful Administrator login occurred.
4. Correlate failed and successful login timestamps.
5. Determine whether the source IP addresses belong to authorized systems.

9. Conclusion

This investigation identified 30 reported failed Administrator login events from two source IP addresses. The activity requires further examination to determine its cause and security impact.

Investigation Status: Initial analysis completed – further investigation pending. 


