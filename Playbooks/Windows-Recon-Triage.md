# Triage Playbook: Windows Reconnaissance Commands

**Status:** Draft reference playbook. The Splunk queries were tested in a home lab in December 2026. The KQL queries have not yet been run.
**Linked detection:** [Windows Reconnaissance Commands](../Sigma-Rules/Windows-Recon-Commands/README.md)

**Author:** Francis Fabrizi (Logiksec)

This is a generic reference playbook written for a portfolio. It is based on public frameworks and on the detection in this repository. It is not a procedure from any organisation, and all names, hosts and IP addresses in the examples are fictional.

## 1. Purpose

Help an analyst decide whether an alert for Windows reconnaissance commands is routine administration, suspicious activity or evidence of an intrusion, and what to do next.

## 2. Trigger

| Item | Detail |
|---|---|
| Detection | Windows Reconnaissance Commands (Sigma, Splunk, Sentinel, Elastic) |
| Log source | Windows Security Event ID 4688 with command-line auditing |
| Severity | Low for a single event; raise on correlation (3 or more categories in 5 minutes) |
| ATT&CK | T1033, T1016, T1082, T1087, T1069, T1482, T1018 |

Reconnaissance on its own is not an intrusion. Administrators run these commands every day. The value of triage is in the context around them.

## 3. Triage questions

Answer these in order. Stop when the evidence is clear.

1. **Who ran it?** Is it a standard user, an administrator or a service account? Is the account expected to run these commands?
2. **Where?** Server, workstation or domain controller? Is it a host where this activity is normal (jump host, admin workstation)?
3. **What ran it?** What is the parent process? `cmd.exe` launched by `explorer.exe` is very different from one launched by `winword.exe`, `w3wp.exe` or `wmiprvse.exe`.
4. **How many, how fast?** A single `whoami` is weak. Several different discovery tools within minutes is stronger.
5. **What happened just before?** A new logon, a remote logon, a phishing attachment, a script download or a new service?
6. **What happened just after?** Credential access, lateral movement, new accounts, or data staging?
7. **Is it spreading?** Has the same user or source run similar commands on other hosts?
8. **Is it expected?** Is there a change record, a helpdesk ticket or a known tool (inventory, onboarding scripts) that explains it?

## 4. Queries

Replace the example values. These queries are drafts and should be checked against your own data.

### 4.1 Timeline for the host and user (Sentinel KQL)

```kql
let host = "WORKSTATION01";
let user = "jsmith";
let alertTime = datetime(2026-01-01T10:00:00Z);
SecurityEvent
| where EventID == 4688
| where Computer startswith host and SubjectUserName =~ user
| where TimeGenerated between (alertTime - 30m .. alertTime + 30m)
| project TimeGenerated, Computer, SubjectUserName,
          NewProcessName, CommandLine, ParentProcessName
| order by TimeGenerated asc
```

Look at the parent process and at anything unusual before and after the recon commands.

### 4.2 Burst check: distinct recon tools in 5 minutes (Sentinel KQL)

```kql
SecurityEvent
| where EventID == 4688 and TimeGenerated > ago(24h)
| extend Image = tolower(NewProcessName), Cmd = tolower(CommandLine)
| where Image endswith @"\whoami.exe"
     or Image endswith @"\ipconfig.exe"
     or Image endswith @"\systeminfo.exe"
     or (Image matches regex @"\\net1?\.exe$" and Cmd matches regex @" (user|group|localgroup)")
     or (Image endswith @"\nltest.exe" and Cmd matches regex @"/(domain_trusts|trusted_domains|dclist|dsgetdc:)")
| summarize Tools = make_set(Image), ToolCount = dcount(Image), Events = count()
    by Computer, SubjectUserName, Window = bin(TimeGenerated, 5m)
| where ToolCount >= 3
| order by Window desc
```

This counts distinct tools, which is a simpler measure than the ATT&CK categories used in the Python reference implementation, so results will not match it exactly.

### 4.3 How unusual is this for the user? (Sentinel KQL)

```kql
let user = "jsmith";
SecurityEvent
| where EventID == 4688 and TimeGenerated > ago(30d)
| where SubjectUserName =~ user
| where tolower(NewProcessName) matches regex @"\\(whoami|ipconfig|systeminfo|nltest|net1?)\.exe$"
| summarize Events = count(), Hosts = dcount(Computer) by Day = bin(TimeGenerated, 1d)
| order by Day asc
```

A user with no history of these commands suddenly running them is more interesting than one who runs them daily.

### 4.4 Same user on other hosts (Sentinel KQL)

```kql
let user = "jsmith";
SecurityEvent
| where EventID == 4688 and TimeGenerated > ago(24h)
| where SubjectUserName =~ user
| where tolower(NewProcessName) matches regex @"\\(whoami|ipconfig|systeminfo|nltest|net1?)\.exe$"
| summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Events = count() by Computer
| order by FirstSeen asc
```

Reconnaissance moving across several hosts in a short time can indicate lateral movement.

### 4.5 Logon context on the host (Sentinel KQL)

```kql
let host = "WORKSTATION01";
let alertTime = datetime(2026-01-01T10:00:00Z);
SecurityEvent
| where EventID == 4624 and Computer startswith host
| where TimeGenerated between (alertTime - 2h .. alertTime)
| project TimeGenerated, TargetUserName, LogonType, IpAddress, WorkstationName
| order by TimeGenerated desc
```

Logon types 3 (network) and 10 (remote interactive) from an unexpected source address deserve attention.

### 4.6 Splunk equivalents

These were tested in a home lab (December 2026) against a Windows 11 host with Security Event ID 4688 and command-line auditing, collected as the classic `WinEventLog` format. Replace the index, host and user with your own values. Field names depend on how the events are collected: with the XML format or a different add-on they will differ, so check one event before relying on these.

Two things in the classic format are easy to get wrong:

- **`Account_Name` holds two values.** The first is the account that started the process and the second is the account the new process runs as. For a user running commands, the first value is the user. For processes Windows starts during a logon, the first value is the computer account (for example `WS01$`) and the user is the second. Searching `Account_Name="user"` matches either value and returns a lot of system noise, so these queries take the first value.
- **The parent process field is `Creator_Process_Name`.**

Timeline:

```spl
index=wineventlog sourcetype=WinEventLog EventCode=4688 ComputerName="WS01*"
earliest=-30m latest=+30m
| eval Actor=mvindex(Account_Name,0)
| where Actor="j.smith"
| table _time ComputerName Actor New_Process_Name Process_Command_Line Creator_Process_Name
| sort 0 _time
```

Burst check:

```spl
index=wineventlog sourcetype=WinEventLog EventCode=4688 earliest=-24h
| eval Actor=mvindex(Account_Name,0)
| eval Tool=replace(lower(New_Process_Name),"^.*\\\\","")
| eval Tool=if(Tool="net1.exe","net.exe",Tool)
| where match(Tool,"^(whoami|ipconfig|systeminfo|nltest|net)\\.exe$")
| bin _time span=5m
| stats dc(Tool) as ToolCount values(Tool) as Tools count by _time ComputerName Actor
| where ToolCount>=3
```

Notes from testing:

- The timeline returned every process the user started, including normal desktop activity such as the browser and OneDrive. The reconnaissance commands appear as `powershell.exe` children, so filter on the process name if the list is long.
- Each `net` command also starts `net1.exe`. The first version of the burst check counted `net.exe` and `net1.exe` as two tools, which inflated the count, so the query above treats them as one.
- `bin` uses fixed five-minute clock windows. In the test, eleven events in about two minutes were split across the 16:00 and 16:05 windows. Activity that straddles a boundary can therefore fall below the threshold or raise two separate alerts. The Python correlation in this repository uses a sliding window and raised one alert.

## 5. Decision guide

| Finding | Likely outcome | Action |
|---|---|---|
| Administrator or known tool, expected host, matches a ticket or routine | Benign | Close as false positive. Note the pattern for tuning. |
| Single command, normal parent, user has done it before | Probably benign | Close with a note, or watch the user briefly. |
| Several recon tools in minutes, unusual user or host, normal parent | Suspicious | Check logons, other hosts and activity after. Escalate if the user cannot be confirmed. |
| Recon launched by an Office app, web server, WMI or script host | Suspicious to likely malicious | Escalate immediately. |
| Recon followed by credential access, new accounts, remote execution or file staging | Likely confirmed | Escalate as an incident. |
| Recon across several hosts from the same user or source | Likely lateral movement | Escalate as an incident and widen the scope. |

## 6. Escalation

Escalate when any of the following apply:

- The parent process is unexpected.
- The user cannot be verified as the person running the commands.
- Reconnaissance is followed by credential, persistence or lateral movement activity.
- Activity appears on a domain controller or other critical asset.
- The activity spans multiple hosts.

When handing over, include: the alert time, host, user, full command lines, parent process chain, logon context, what you checked and what you ruled out, and your assessment.

## 7. Containment options

Containment is usually decided with the incident lead or system owner, not by the triage analyst alone. Options include:

- Isolate the host through the EDR.
- Disable the account or force a password reset.
- Revoke active sessions and tokens.
- Block a suspicious source address.

Preserve evidence before taking disruptive action where possible.

## 8. Known false positives

- Legitimate IT administrator activity
- Helpdesk troubleshooting scripts
- Asset inventory and CMDB tools
- Onboarding and maintenance scripts
- Approved Active Directory discovery and administration

Record each confirmed false positive so the detection can be tuned, for example by excluding a named tool, host or service account.

## 9. Limitations

- Command-line logging must be enabled for Event ID 4688 or the detection and these queries lose most of their value.
- The detection has a known low-and-slow gap: reconnaissance spread over a long period will not trigger the correlation.
- The Splunk queries were tested on one host and one user in a small lab. The KQL queries have not been run.
- The Splunk burst check uses fixed five-minute windows, so activity that crosses a window boundary can be split or missed.
- Living-off-the-land activity is hard to separate from administration. Context decides the outcome, not the commands alone.

## 10. References

- MITRE ATT&CK: https://attack.mitre.org/
- NIST SP 800-61 Rev. 3, Incident Response Recommendations and Considerations
