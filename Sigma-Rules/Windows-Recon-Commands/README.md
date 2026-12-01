# Windows Reconnaissance Commands Detection

## 1. Overview

This project demonstrates the development and validation of a Sigma detection rule designed to identify Windows reconnaissance activity, plus a correlation rule that reduces noise by looking for several different commands on one host.

The detection focuses on commonly used Windows commands that can help an attacker enumerate user accounts, gather system information and discover network configuration.

The rule is written in vendor-neutral Sigma YAML and converted into Splunk SPL using the Splunk Common Information Model (CIM) pipeline. Equivalent queries are provided for Microsoft Sentinel (KQL) and Elastic Security (KQL).

## 2. Detection Objective

Identify execution of the following Windows commands:
 
| Command | Purpose |
|---|---|
| `whoami.exe` | Identify the current user and security context |
| `ipconfig.exe` | Discover network configuration |
| `nltest.exe` | Enumerate domain and Active Directory information |
| `systeminfo.exe` | Gather operating system and system details |
| `net.exe`, `net1.exe` | Enumerate users, groups and local groups |

These commands are legitimate administrative tools. However, their execution can also form part of attacker reconnaissance following initial access. net1.exe is included because net.exe calls it internally and it can be run directly.

## 3. MITRE ATT&CK Mapping

| Technique | Name | Relevant activity |
|---|---|---|
| [T1087](https://attack.mitre.org/techniques/T1087/) | Account Discovery | User and group enumeration |
| [T1082](https://attack.mitre.org/techniques/T1082/) | System Information Discovery | Gathering operating system information |
| [T1016](https://attack.mitre.org/techniques/T1016/) | System Network Configuration Discovery | Discovering network configuration |

## 4. Detection Logic

### Base rule (`level: low`)
 
The Sigma rule uses Windows process creation telemetry. It identifies:
 
- Execution of selected reconnaissance binaries.
- Execution of `net.exe` or `net1.exe` with arguments associated with user and group enumeration.
Condition: `1 of selection_*`. An event matching any selection block triggers the rule. A single match is low confidence on its own.

## 5. Implementations

| Platform | File | Notes |
|---|---|---|
| Sigma (base) | `proc_creation_win_recon_commands.yml` | Vendor-neutral rule |
| Sigma (correlation) | `proc_creation_win_recon_commands_correlation.yml` | References the base rule by `id`; do not change that `id` |
| Splunk SPL | `conversions/splunk-output.txt`, `win_recon_commands.spl`, `win_recon_commands_correlation.spl` | CIM `Endpoint.Processes` data model |
| Microsoft Sentinel KQL | `conversions/win_recon_commands.kql`, `win_recon_commands_correlation.kql` | `SecurityEvent`, Event ID 4688 |
| Elastic Security KQL | `conversions/win_recon_commands_elastic.kql` | ECS fields; base detection only |
 
### Splunk
 
The Sigma rule was converted into SPL using the `splunk_cim` processing pipeline:
 
```
sigma convert -t splunk -p splunk_cim Sigma-Rules/windows-recon-commands/proc_creation_win_recon_commands.yml
```
 
Output fields: `Processes.process_path` and `Processes.process`, which correspond to the CIM process data model. The query assumes that process telemetry is available and mapped to the CIM data model.
 
### Microsoft Sentinel
 
- Table: `SecurityEvent`
- Event ID: 4688 (Process Creation)
- Fields analysed: `NewProcessName`, `CommandLine`, `SubjectUserName`, `Computer`, `TimeGenerated`
Windows process creation auditing must be enabled, and the policy *Include command line in process creation events* must be on to capture arguments. The workspace must ingest Windows Security Events into the `SecurityEvent` table.
 
### Elastic Security
 
- Platform: Elastic Security, Kibana Query Language (KQL), Elastic Common Schema (ECS)
- Fields analysed: `event.category`, `event.type`, `process.name`, `process.args`
The Elastic environment must collect process creation telemetry and populate the relevant ECS fields. The query is designed as a KQL filter within an Elastic Security detection rule. There is no Elastic correlation version yet.

## 6. Validation status

| Item | Status |
|---|---|
| Original Sigma rule parsed and validated with pySigma | Done, no findings |
| Original Splunk conversion | Completed |
| Updated base rule (`net1.exe`) re-validated with pySigma | [ ] Pending |
| Correlation rule validated and converted | [ ] Pending (check backend support for correlation rules) |
| Tested against lab telemetry: Splunk | [ ] Pending |
| Tested against lab telemetry: Sentinel | [ ] Pending |
| Tested against lab telemetry: Elastic | [ ] Pending |
 
Successful parsing and conversion do not establish detection effectiveness. Further testing against representative endpoint telemetry is required.

## 7. Potential false positives

Legitimate activity may trigger this detection, including:
 
- IT administrator troubleshooting
- Helpdesk support activity
- System inventory tools
- Automated asset discovery
- Configuration management, onboarding and maintenance scripts
Additional investigation should consider the user account, parent process, command-line arguments, host role and surrounding activity.

## 8. Limitations and future improvements

Current limitations:
 
- The rule detects command execution, not malicious intent.
- Legitimate administrative activity may generate alerts.
- Detection depends on suitable Windows process creation telemetry, including command lines.
- The Splunk implementation depends on CIM field mappings and data model availability.
- The KQL and SPL correlation queries use fixed five-minute buckets, so activity split across a boundary can be missed.
- Matching on file name can be avoided by renaming binaries.
- No production detection effectiveness has been established.

Potential improvements:
 
- Add parent-process and user-context analysis.
- Add an `OriginalFileName` variant for Sysmon or Defender data.
- Add an Elastic threshold or EQL correlation version.
- Test against representative Windows event telemetry and tune based on observed false positives.

## 9. Development and attribution

This project builds on practical detection engineering training and hands-on exercises. The rule has been independently documented, validated and converted for this portfolio.
 
Training source: TryHackMe.

## 10. Disclaimer

This detection is experimental and intended for educational and professional development purposes. It should be tested and tuned against the target environment before being considered for production deployment.

This detection is experimental and intended for educational and professional development purposes. It should be tested and tuned against the target environment before being considered for production deployment.
