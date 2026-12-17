# Low-and-Slow Microsoft 365 Password Spray: Detection Ideas

**Source report:** Fluency Security, "Advisory: Ongoing Microsoft 365 Password Spray and OpenBullet / SilverBullet Credential Stuffing", 1 November 2026
**Link:** https://manual.fluencysecurity.com/splash/2026-11-01-m365-password-spray/
**Write-up by:** Francis Fabrizi (Logiksec)
**Status:** Published. The detection ideas have not been tested.

This is my own summary of a public report, written to find detection ideas. It is not a replacement for the original, which has the full evidence and Fluency's own rules and queries. Please read the original for the details.

## 1. Summary

Fluency reports an ongoing password spray against Microsoft 365 and Entra ID accounts, seen since at least 1 October 2026. It reached 42 of the 104 tenants Fluency monitors. Some of the traffic appears to come from credential-stuffing configurations for the OpenBullet and SilverBullet tools.

The campaign is "low and slow". In the largest tenant Fluency reports about 3,400 attempts over 30 days. The source IP address changed almost every attempt, so no single address stood out. In some tenants the attacker did find correct passwords, but according to the report multi-factor authentication or Smart Lockout stopped every one of those sign-ins, and no successful attacker sign-in was found.

## 2. What the report observed

| Area | Observation in the report |
|---|---|
| Target application | Mostly Outlook Web (Exchange Online) browser sign-ins. One tenant also saw attempts against the Office home page |
| User agent | A fixed Chrome-style string that ends at the WebKit version with nothing after it, and, from 3 October, the literal unfilled placeholder `<RndUA>` |
| Result codes | About half of attempts ended in Smart Lockout (50053). Most of the rest were wrong passwords (50126). A rare correct password ended in an MFA prompt (50074 or 50076) or a lockout |
| Source IPs | Rotated on almost every attempt. In the largest tenant, 2,173 addresses appeared over 30 days, 92% were used once and none more than five times. No address was used against more than four accounts |
| Hosting | Mostly cloud and hosting providers, rather than home or office connections |
| Other tools | Azure CLI and Azure AD PowerShell over the ROPC flow, SMTP basic authentication, and generic Go and Python HTTP clients |

## 3. MITRE ATT&CK mapping

This mapping is mine. The report does not give ATT&CK IDs.

| Tactic | Technique |
|---|---|
| Credential access | T1110.003 Brute Force: Password Spraying |
| Credential access | T1110.004 Brute Force: Credential Stuffing |
| Initial access | T1078.004 Valid Accounts: Cloud Accounts (only if a sign-in succeeds) |

## 4. Detection ideas

### 4.1 The classic spray rule, and why it would miss this

The usual spray detection counts how many different accounts fail from one source address in a short period. That works against a simple spray. It would probably not fire here, because no address was used against more than four accounts. This is the gap my planned password spray rule has to cover.

### 4.2 Distributed low-and-slow spray

Count across the whole tenant instead of per address. Signals to combine:

- Many failed sign-ins (50126 and 50053) across many different accounts over hours or days.
- Almost every attempt comes from a different IP address, so the ratio of distinct addresses to attempts is close to one.
- The same application, such as Outlook Web, and the same user agent on all of it.

The pivot is the shared behaviour (application, user agent, result codes), not the address. Choosing thresholds and time windows is the hard part, and the numbers above are from one vendor's tenants, so I would tune them on real data before trusting them.

### 4.3 Unusual user agents

- The literal placeholder `<RndUA>` should not appear in a real browser sign-in.
- A Chrome-style string that stops after the WebKit version, with no Chrome or Safari part, looks incomplete.

This is cheap to detect, but brittle. The attacker can fix the string at any time, so I would treat it as a hunting lead and not a lasting rule.

### 4.4 Correct password, blocked by MFA (highest value)

The report's own advice is to treat any account with a correct-password sign-in as exposed, even if the sign-in was blocked. A detection idea: a sign-in that failed on MFA (50074 or 50076), or was stopped by lockout after a correct password, from an address, hosting provider or user agent that account has never used. The right response is a password reset, session revocation and a review of the account's MFA methods, app consents and inbox rules, not just closing the alert.

### 4.5 Configuration checks rather than detections

The report recommends blocking legacy authentication, disabling SMTP AUTH where it is not needed, restricting Azure CLI, PowerShell and the ROPC flow to administrators, and requiring MFA for every user and app. These are controls, not detections, but a query that lists sign-ins using them shows where the exposure is.

### 4.6 What I would prioritise

1. **Correct password with MFA failure from an unfamiliar source (4.4).** Few false positives, and it means a password is known to the attacker.
2. **Tenant-wide distributed spray (4.2).** The one that fills the gap in the classic rule.
3. **User agent hunting (4.3).** Quick to run, useful while the campaign is active.

## 5. Testing plan

Nothing here has been tested yet. I plan to:

1. Use a test tenant that I own, or sample sign-in data in the Entra `SigninLogs` format, and never run any spraying against a tenant I do not own.
2. Generate a few failed sign-ins to the test accounts with a mix of wrong passwords, lockouts and an MFA prompt.
3. Run the classic per-address rule and the tenant-wide rule against the same data and record which one fires.

   *Progress (December 2026):* steps 1 and 2 were done on a small scale. A test tenant I own, five test accounts and one spray round from one IP address. The playbook's per-address query and its correct-password check were run on that capture. The tenant-wide rule was not, because a single source address cannot test it. The remaining ideas are still untested.
4. Record false positives, such as shared office addresses and password resets, then update the status.

## 6. Limitations

- This write-up is based only on one vendor's public advisory. I have not seen the underlying data.
- The figures come from the 104 tenants Fluency monitors. They may not match other tenants or other times.
- The report describes sign-ins that were blocked, so it says little about what the attacker does after a successful sign-in.
- The user agent and result code details can change quickly.
- I have left out IP addresses and detection rule IDs. The original lists them.
- The detection ideas are untested and may be noisy in real environments.

## 7. Related work in this repository

- [Password Spraying triage playbook](../Playbooks/Password-Spraying-Triage.md)

## 8. Credit

All findings come from Fluency Security's public advisory, linked at the top of this document. Please refer to it for the full analysis.
