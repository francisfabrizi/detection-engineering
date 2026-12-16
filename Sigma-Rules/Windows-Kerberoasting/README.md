# Kerberoasting detections (T1558.003)

Sigma rules and Splunk searches for Kerberoasting, built and tested in my home lab
(Windows Server 2025 domain controller, Windows 11 clients, Splunk Enterprise,
attacks from Kali with Impacket).

| Rule | What it catches | Level |
|---|---|---|
| `sigma/win_security_kerberoasting_rc4_tgs_user_account.yml` | Successful RC4 (0x17) service ticket for a user-based service account | High |
| `sigma/win_security_kerberos_tgs_etype_not_supported.yml` | Service ticket refused with 0xE (encryption type not supported) | Low |
| `sigma/win_security_kerberoasting_blocked_attempts_correlation.yml` | Two or more 0xE refusals from one address in 15 minutes | Medium |
| `sigma/win_security_kerberos_rc4_tgt_request.yml` | TGT issued with RC4, typical of Impacket and legacy clients | Medium |

## What happened in the lab

1. From Kali, `impacket-GetUserSPNs` was run as an ordinary domain user against a
   service account with an SPN (`svc_sql`).
2. **The first four attempts were refused.** Since the January 2026 Windows updates
   (CVE-2026-20833), the domain controller will not issue RC4 service tickets for
   accounts with default settings. Each attempt left a 4768 (RC4 TGT) followed within
   milliseconds by a 4769 with failure code 0xE from the attacker's address.
3. RC4 was then deliberately re-enabled, on the account (`msDS-SupportedEncryptionTypes = 4`)
   and in the Default Domain Controllers Policy, to simulate a legacy misconfiguration.
4. The next attempt returned an RC4 ticket (`$krb5tgs$23$`). Hashcat cracked the weak
   password in 79 seconds on four CPU cores (rockyou with the best66 rule).
5. The RC4 service ticket rule fired on exactly that one event, with no false positives
   from the rest of the domain's Kerberos traffic.

**Takeaway:** default 2026 hardening stops the textbook RC4 Kerberoast, but the attempt
is still visible, and one legacy setting is enough to make the attack work again.

## Splunk searches (as tested)

These use the field names from the Splunk Add-on for Microsoft Windows with classic
(non-XML) event rendering.

**RC4 service ticket for a user account**

```spl
index=wineventlog EventCode=4769 Ticket_Encryption_Type=0x17 Failure_Code=0x0
  Service_Name!="*$" Service_Name!="krbtgt"
| eval Client_Address=replace(Client_Address, "^::ffff:", "")
| stats count, values(Service_Name) as services, min(_time) as first_seen
  by Account_Name, Client_Address
| convert ctime(first_seen)
```

**Repeated 0xE refusals from one address (blocked Kerberoasting)**

```spl
index=wineventlog EventCode=4769 Failure_Code=0xE
| eval Client_Address=replace(Client_Address, "^::ffff:", "")
| bin _time span=15m
| stats count by _time, Client_Address
| where count >= 2
```

**RC4 TGTs**

```spl
index=wineventlog EventCode=4768 Ticket_Encryption_Type=0x17 Result_Code=0x0
| eval Client_Address=replace(Client_Address, "^::ffff:", "")
| stats count, values(Account_Name) as accounts by Client_Address
```

## Converting the Sigma rules

```bash
pip install sigma-cli
sigma plugin install splunk
sigma convert -t splunk -p splunk_windows sigma/win_security_kerberoasting_rc4_tgs_user_account.yml
```

The converted query uses Sigma's field names (`TicketEncryptionType`, `Status`,
`ServiceName`). These match XML-rendered events; with classic rendering, use the
tested searches above or add a field-mapping pipeline.

## Remediation

- Use group Managed Service Accounts (gMSA) where possible, or 25+ character random
  passwords for service accounts.
- Set service accounts to AES only (`msDS-SupportedEncryptionTypes = 24`) and remove
  RC4 from the domain controller Kerberos policy.
- Keep the 0xE and RC4 TGT rules running after RC4 is removed. They still show
  attempts by anyone holding valid domain credentials.

## MITRE ATT&CK

- Tactic: Credential Access (TA0006)
- Technique: Steal or Forge Kerberos Tickets: Kerberoasting (T1558.003)
