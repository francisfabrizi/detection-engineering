# Triage Playbook: Password Spraying

**Status:** Draft reference playbook. Queries 5.1 and 5.2 were run in December 2026 on a small lab capture of Entra sign-ins. The other queries have not been run.
**Linked detection:** Password Spraying (T1110.003), planned and not yet published in this repository.
**Author:** Francis Fabrizi (Logiksec)

This is a generic reference playbook written for a portfolio. It is based on public frameworks and common cloud and Windows log sources. It is not a procedure from any organisation, and all names and IP addresses in the examples are fictional (the IP addresses come from documentation ranges).

## 1. Purpose

Help an analyst decide whether a burst of failed sign-ins is a password spraying attempt, whether any account was compromised, and what to do next.

## 2. Background

Password spraying tries a small number of common passwords against many accounts, instead of many passwords against one account. This avoids per-account lockouts, so the signal is spread across accounts:

- Many different usernames from one source (or a small set of sources)
- Very few failures per username
- Often against internet-facing sign-in pages, VPNs, email and legacy protocols

The danger is the one success hidden among the failures. Triage must therefore answer two questions: is this a spray, and did anything succeed?

## 3. Trigger

| Item | Detail |
|---|---|
| Detection | Password Spraying (planned) |
| Log sources | Entra ID sign-in logs (`SigninLogs`), Windows Security Event IDs 4625 and 4624 |
| Severity | Medium for a spray with no success; High if any account succeeded |
| ATT&CK | T1110.003 Password Spraying |

## 4. Triage questions

1. **Is the pattern a spray?** Many accounts, few attempts per account, from one source or a small set of sources.
2. **Who is the source?** IP address, country, ASN, hosting provider or anonymisation service. Is it a known corporate egress, VPN or partner?
3. **Who is targeted?** A random sample of the directory, or specific people such as executives, administrators or service accounts?
4. **What is targeted?** Which application, protocol and client? Legacy authentication is a common target.
5. **Did any attempt succeed?** This decides the severity.
6. **If a success exists, was it protected?** Was MFA required and passed? Was the sign-in blocked by conditional access? Is the location, device and user agent normal for that user?
7. **What happened after the success?** Mailbox rules, forwarding, MFA method changes, OAuth consent, new devices, file access.
8. **Is it ongoing or distributed?** Has the source changed? Spreads can rotate IP addresses, so pivot on user agent, timing and target application.
9. **Could it be benign?** Shared NAT or proxy, a misconfigured service or a mobile device with an old password, or an approved security test.

## 5. Queries

Replace the example values. These queries are drafts and should be checked against your own data. Thresholds are illustrative and need tuning to your environment.

### 5.1 Spray pattern by source IP (Entra ID sign-ins, KQL)

```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50034")   // invalid password, user not found
| summarize FailedAttempts = count(),
            Users = dcount(UserPrincipalName),
            Apps = make_set(AppDisplayName, 5),
            FirstSeen = min(TimeGenerated),
            LastSeen = max(TimeGenerated)
    by IPAddress
| extend AttemptsPerUser = round(todouble(FailedAttempts) / Users, 1)
| where Users >= 10 and AttemptsPerUser <= 5
| order by Users desc
```

Many users with a low number of attempts per user is the spray signature. A single user with many attempts is more like brute force.

### 5.2 Did anything succeed from that source? (KQL)

```kql
let ip = "203.0.113.10";
SigninLogs
| where TimeGenerated > ago(24h) and IPAddress == ip
| summarize Failures = countif(ResultType in ("50126", "50034")),
            Successes = countif(ResultType == "0"),
            CorrectPasswordNotCompleted = countif(ResultType in ("50055", "50074", "50076")),
            FirstSeen = min(TimeGenerated),
            LastSeen = max(TimeGenerated)
    by UserPrincipalName
| where Successes > 0 or CorrectPasswordNotCompleted > 0
| order by LastSeen desc
```

Any row here is a potentially compromised account and raises the severity. A correct password does not always show as a plain success (code 0). In a lab test, a correct password for an account that had to change its password was logged as 50055 (password expired, interrupted), and codes 50074 and 50076 mean the password was correct but MFA stopped the sign-in. Treat all of these as an exposed password.

Notes from testing (December 2026): I exported eight interactive sign-ins from my own test tenant, made up of one spray round (one password tried once against five test accounts from one IP address over about eight minutes) plus three admin sign-ins. I loaded the CSV into a free Azure Data Explorer cluster and renamed the columns to match `SigninLogs`, so queries 5.1 and 5.2 ran as written, with two changes. The time window was `ago(24h)` because the data was older than an hour, and `ResultType` is text in this table, so the comparison is with `"0"`, not `0`.

- **5.1** returned no rows with the threshold of 10 users, because the lab only has four failing accounts. With the threshold lowered to 4 it returned one row: 4 failed attempts, 4 users, 1.0 attempts per user.
- **5.2** returned the test account whose password was correct but logged as 50055, and my own admin account, which signed in from the same IP. The original version, which only counted code 0, would have missed the first of these.
- The test used one IP address and one application (My Apps). It does not test spreads over many addresses.

### 5.3 Inspect the successful sign-ins (KQL)

```kql
let users = dynamic(["user1@example.com", "user2@example.com"]);
SigninLogs
| where TimeGenerated > ago(24h) and ResultType in ("0", "50055", "50074", "50076")
| where UserPrincipalName in (users)
| project TimeGenerated, UserPrincipalName, IPAddress, Location,
          AppDisplayName, ClientAppUsed, UserAgent,
          AuthenticationRequirement, ConditionalAccessStatus
| order by TimeGenerated asc
```

Single-factor success, legacy client apps and an unfamiliar user agent or location are the things to look for.

### 5.4 Post-sign-in activity: security info changes (KQL)

```kql
let users = dynamic(["user1@example.com"]);
AuditLogs
| where TimeGenerated > ago(24h)
| where OperationName has_any ("security info", "Add authentication method", "Consent to application")
| where tostring(InitiatedBy) has_any (users)
| project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources
| order by TimeGenerated asc
```

Attackers often register their own MFA method or consent to an application to keep access.

### 5.5 Windows and on-premises: spray pattern (KQL)

```kql
SecurityEvent
| where EventID == 4625 and TimeGenerated > ago(1h)
| where LogonType in (3, 10)   // network, remote interactive
| summarize FailedAttempts = count(), Users = dcount(TargetUserName) by IpAddress
| extend AttemptsPerUser = round(todouble(FailedAttempts) / Users, 1)
| where Users >= 10 and AttemptsPerUser <= 5
| order by Users desc
```

### 5.6 Splunk equivalent (Windows)

```spl
index=windows sourcetype="WinEventLog:Security" EventCode=4625 earliest=-1h
| where Logon_Type=3 OR Logon_Type=10
| stats count as FailedAttempts dc(TargetUserName) as Users by IpAddress
| eval AttemptsPerUser=round(FailedAttempts/Users,1)
| where Users>=10 AND AttemptsPerUser<=5
| sort - Users
```

Field names such as `Logon_Type` and `TargetUserName` vary with the add-on and parsing in use, so check them in your environment.

## 6. Decision guide

| Finding | Likely outcome | Action |
|---|---|---|
| Few users, known egress IP or service, matches an old-password device or sync | Benign | Close as false positive, and help the user fix the stale credential. |
| Spray pattern, no successes, blocked by lockout or conditional access | Attempt only | Record the source, monitor, consider blocking and add to the report. |
| Spray pattern, success with MFA required and passed by a normal device and location | Probably benign | Confirm with the user if anything looks unusual. |
| Spray pattern, success with single-factor, legacy auth or unfamiliar location or device | Likely compromised account | Escalate as an incident and begin containment. |
| Success followed by mailbox rules, MFA changes, consent grants or data access | Confirmed compromise | Escalate as a high-severity incident. |
| Spray hits privileged or service accounts | Higher risk | Escalate regardless of success. |

## 7. Escalation

Escalate when any of the following apply:

- Any targeted account signed in successfully from the attacking source.
- A successful sign-in did not require MFA or used legacy authentication.
- Privileged, executive or service accounts are targeted.
- Post-sign-in changes appear (mail rules, MFA methods, app consent).
- The spray is large, sustained or distributed across many sources.

When handing over, include: the time range, source addresses, number of targeted accounts, the target application, any accounts with successful sign-ins, post-sign-in findings, and what you checked and ruled out.

## 8. Containment options

Containment is usually decided with the incident lead or identity owner, not by the triage analyst alone. Options include:

- Reset the password and revoke active sessions and refresh tokens for any compromised account.
- Remove unauthorised MFA methods and app consents.
- Block legacy authentication.
- Block or rate-limit the source (limited value if the attacker rotates addresses).
- Require MFA through conditional access for the affected application or users.
- Notify the affected users.

Preserve the sign-in and audit evidence before making changes where possible.

## 9. Known false positives

- Shared NAT, proxy or VPN egress addresses with many legitimate users
- Misconfigured applications or services using an outdated password
- Mobile devices and mail clients retrying with an old password after a reset
- Approved security testing or red team exercises
- Single sign-on or federation issues causing mass failures

## 10. Limitations

- Thresholds depend on the environment. Too low creates noise, too high misses slow sprays.
- Low-and-slow sprays spread over days or many source addresses can fall below a fixed threshold.
- Sign-in log fields and result codes differ between tenants, licences and log pipelines.
- Only queries 5.1 and 5.2 have been run, on eight sign-ins from one source IP. Queries 5.3 to 5.6 have not been run. The data was loaded into Azure Data Explorer with renamed columns, not into Sentinel, so field names in a live workspace should be checked.
- This playbook is linked to a detection that has not been written yet.

## 11. References

- MITRE ATT&CK T1110.003 Password Spraying: https://attack.mitre.org/techniques/T1110/003/
- NIST SP 800-61 Rev. 3, Incident Response Recommendations and Considerations
- Microsoft Entra sign-in error codes: https://learn.microsoft.com/entra/identity-platform/reference-error-codes
