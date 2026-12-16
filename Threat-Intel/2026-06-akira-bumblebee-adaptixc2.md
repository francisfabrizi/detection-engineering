# From Bing Search to Akira Ransomware: Detection Ideas

**Source report:** The DFIR Report, "From Bing Search to Ransomware: Bumblebee and AdaptixC2 Deliver Akira", 29 June 2026
**Link:** https://thedfirreport.com/2026/06/29/from-bing-search-to-ransomware-bumblebee-and-adaptixc2-deliver-akira-3/
**Write-up by:** Francis Fabrizi (Logiksec)
**Status:** Published. The detection ideas have not been tested.

This is my own summary of a public report, written to find detection ideas. It is not a replacement for the original, which has the full evidence, timeline and indicators. Please read the original for the details.

## 1. Summary

An employee searched Bing for a legitimate IT monitoring product and landed on a lookalike site that served a trojanised installer. An IT administrator later ran it on a host. It installed the real product as cover and quietly loaded the BumbleBee loader through DLL side-loading. About five hours later the intruders switched to a second command-and-control framework, AdaptixC2. They moved to domain administrator access, created their own privileged accounts, copied data out over SFTP and, about 44 hours after the first compromise, deployed Akira ransomware.

The report also describes a related intrusion from the same campaign where ransomware was deployed in roughly nine hours.

## 2. Attack chain in brief

| Stage | What happened |
|---|---|
| Initial access | Search engine poisoning led to a lookalike download site and a trojanised installer |
| Execution | An administrator ran the installer. A legitimate-looking binary loaded a malicious DLL placed next to it (DLL side-loading) |
| Command and control | BumbleBee first, then AdaptixC2 about five hours later, launched through WMI |
| Discovery | Host, user, domain, trust and group enumeration with built-in commands and PowerShell |
| Persistence | New domain accounts, one added to Enterprise Admins, and a remote desktop tool installed as a service |
| Credential access | Active Directory database copied through a backup tool, LSASS dumped on several hosts, backup software credentials queried |
| Lateral movement | Mainly RDP with the new privileged account, plus an SSH reverse tunnel |
| Exfiltration | Data sent out over SSH-based transfers, including a large copy through SFTP |
| Impact | Akira ransomware, with shadow copies deleted afterwards |

Approximate timings from the report: about 5 hours to the second C2 framework, about 39 hours to the first large exfiltration and about 44 hours to ransomware.

## 3. MITRE ATT&CK mapping

These are the techniques I selected for detection ideas. The report lists more.

| Tactic | Technique |
|---|---|
| Initial access | T1189 Drive-by Compromise |
| Execution | T1204.002 User Execution: Malicious File |
| Discovery | T1082 System Information Discovery, T1033 System Owner/User Discovery, T1482 Domain Trust Discovery, T1087.002 Domain Account, T1069.002 Domain Groups, T1018 Remote System Discovery |
| Persistence | T1136 Create Account |
| Credential access | T1003.001 LSASS Memory, T1003.003 NTDS |
| Lateral movement | T1021.001 Remote Desktop Protocol |
| Exfiltration | T1048 Exfiltration Over Alternative Protocol |
| Impact | T1486 Data Encrypted for Impact, T1490 Inhibit System Recovery |

## 4. Detection ideas

### 4.1 Reconnaissance (existing rule)

The report describes discovery with `systeminfo`, `whoami /groups`, `nltest /dclist:`, `nltest /domain_trusts`, and several `net` commands for users, groups and administrators. Most of these are the commands my [Windows Reconnaissance Commands](../Sigma-Rules/Windows-Recon-Commands/README.md) detection looks for.

Gaps I noticed when comparing the report against my rule:

| Observed behaviour | Covered by my rule? |
|---|---|
| `systeminfo`, `whoami`, `nltest /dclist`, `nltest /domain_trusts` | Yes |
| `net group`, `net user`, `net localgroup` | Yes |
| `net accounts` | No |
| `quser` and `quser /server` | No |
| PowerShell Active Directory enumeration (for example `Get-ADUser`, `Get-ADComputer`) | No, this needs PowerShell logging |

Next steps: consider adding `net accounts` and `quser`, and write a separate PowerShell Active Directory enumeration detection.

The report also notes mixed-case command lines such as `CmD.eXe`. Sigma matching is case-insensitive by default, but I should check how each platform query handles case, especially the Elastic KQL.

### 4.2 Account creation and privileged group changes

The intruders created domain accounts and added one to Enterprise Admins with built-in commands. Worth detecting from both sides:

- Process creation: `net user ... /add /domain` and `net group ... /add /domain`.
- Windows Security events for account creation and privileged group membership changes, which do not depend on how the command was launched.

### 4.3 Credential dumping

- LSASS access through the `comsvcs.dll` MiniDump technique. The report references an existing public Sigma rule for this.
- Backups of the Active Directory database and registry hives created with a backup utility outside a normal backup window.

### 4.4 Execution and evasion

- Suspicious child processes of `WmiPrvSE.exe`. The second-stage payload was launched through WMI. The report references an existing public Sigma rule for this.
- A trusted binary running from an unusual folder, such as a user temp folder, and loading a DLL from the same folder.

### 4.5 Impact

- Shadow copy deletion through WMI or PowerShell. The report references an existing public Sigma rule for this. By this stage the intrusion is advanced, so the value is in alerting fast.

### 4.6 What I would prioritise

1. **Account creation and privileged group changes.** Few legitimate reasons, high value, and easy to test in a lab.
2. **Reconnaissance correlation.** Already built. Extend it with the gaps above and the parent process.
3. **LSASS dump and Active Directory database backup.** High confidence when they fire.

## 5. Testing plan

Nothing here has been tested yet. Once the detection lab is running, I plan to:

1. Replay the discovery commands with Atomic Red Team and check whether the recon rule and correlation fire.
2. Add the missing commands from section 4.1 and re-test.
3. Check mixed-case command lines on each platform.
4. Record false positives and update the status.

## 6. Limitations

- This write-up is based only on the public report. I have not seen the underlying data.
- The report describes one primary intrusion and one related intrusion. It may not represent how other groups behave.
- Command lines in the report are examples, and attackers vary them.
- I have left out network and file indicators. The original report lists them.
- The detection ideas are untested and may be noisy in real environments.

## 7. Related work in this repository

- [Windows Reconnaissance Commands detection](../Sigma-Rules/Windows-Recon-Commands/README.md)
- [Windows Reconnaissance triage playbook](../Playbooks/Windows-Recon-Triage.md)

## 8. Credit

All findings come from The DFIR Report's public write-up, linked at the top of this document. Please refer to it for the full analysis.
