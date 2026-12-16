# Detection Engineering Portfolio

A practical cybersecurity portfolio focused on detection engineering, threat hunting and security monitoring.

Written and maintained by **Francis Fabrizi**, a SOC analyst working with Splunk, Microsoft Sentinel and Microsoft Defender. Each project documents how a detection is developed, validated and implemented across platforms, including the parts that haven't been proven yet.

## Areas of Focus

- **Sigma Rules:** Vendor-neutral detection logic for behaviour seen in endpoint and network telemetry.
- **SIEM Detection:** Converting Sigma rules into platform-specific queries for Splunk, Microsoft Sentinel and Elastic.
- **Detection Validation:** Checking rule structure, documenting false positives and stating the limits of each detection.
- **MITRE ATT&CK:** Mapping detection logic to adversary tactics and techniques.
- **Threat Hunting:** Hypothesis-driven hunts and the investigation work behind them.

## Repository Structure

| Directory | Description |
|---|---|
| `Sigma-Rules/` | Sigma detection rules, each with its platform queries, tests and documentation |
| `Playbooks/` | Reference triage playbooks linked to the detections |
| `Threat-Intel/` | Write-ups of public threat reports, turned into detection ideas |

## Current Projects

### Windows Reconnaissance Commands Detection

A Sigma detection designed to identify Windows reconnaissance activity involving:

- `whoami`
- `ipconfig`
- `nltest`
- `systeminfo`
- `net user`
- `net group`
- `net localgroup`

**MITRE ATT&CK techniques:**

- T1033 – System Owner/User Discovery
- T1016 – System Network Configuration Discovery
- T1082 – System Information Discovery
- T1087 – Account Discovery
- T1069 – Permission Groups Discovery
- T1482 – Domain Trust Discovery
- T1018 – Remote System Discovery

**Implementations:**

- Sigma YAML – vendor-neutral detection rule.
- Splunk CIM query expression – converted using the `splunk_cim` processing pipeline.
- Microsoft Sentinel KQL – using the `SecurityEvent` table and Event ID 4688.
- Elastic Security KQL – using Kibana Query Language and ECS fields such as `process.name` and `process.args`.

**Validation:** The Sigma rule passes `sigma check` and pySigma validation with no issues. A Python reference implementation of the detection and behavioural correlation (host + user, 5-minute sliding window, ≥ 3 ATT&CK discovery categories) has been tested against an anonymised Windows Event ID 4688 dataset: 14 raw reconnaissance events → 9 unique actions → 1 correlation alert. Automated classifier and synthetic burst tests are included. The Splunk, Sentinel and Elastic queries have not yet been executed against this dataset, and a known low-and-slow detection gap is documented.

Full documentation, including telemetry requirements and false positive analysis, is available in `Sigma-Rules/Windows-Recon-Commands/`.

### Kerberoasting Detection

Sigma rules and Splunk searches for Kerberoasting, built and tested in a home lab (Windows Server 2025 domain controller, Windows 11 clients, Splunk Enterprise, attacks from Kali with Impacket). The rules cover:

- RC4 (`0x17`) service tickets issued for user-based service accounts (Event ID 4769)
- Kerberoasting attempts blocked by the January 2026 RC4 hardening, failure code `0xE` (Event ID 4769), with a correlation rule for repeated attempts from one source
- RC4 TGT requests typical of Impacket and legacy clients (Event ID 4768)

**MITRE ATT&CK techniques:**

- T1558.003 – Steal or Forge Kerberos Tickets: Kerberoasting

**Implementations:**

- Sigma YAML – four vendor-neutral rules, including a Sigma correlation rule.
- Splunk SPL – searches written for the Splunk Add-on for Microsoft Windows field names, one of them saved as a scheduled alert.

**Validation:** All four Sigma rules pass `sigma check` with no issues. The Splunk searches were run against live lab telemetry: four refused Kerberoasting attempts (failure code `0xE`), then one successful attempt after RC4 was deliberately re-enabled on a service account and the domain controller. The RC4 service ticket search returned only the attack event, with no false positives from the rest of the domain's Kerberos traffic. The converted Sigma queries have not yet been executed, because the lab uses classic event rendering and Sigma's field names match XML-rendered events.

Full documentation, including the attack timeline and remediation, is available in `Sigma-Rules/Windows-Kerberoasting/`.

## Development Approach

Projects follow a repeatable detection engineering workflow:

1. Identify suspicious behaviour and relevant attack techniques.
2. Develop detection logic using Sigma.
3. Validate the rule structure.
4. Convert detection logic into SIEM-specific queries.
5. Test against representative security telemetry.
6. Document findings, limitations and potential false positives.

## Disclaimer

This repository is intended for educational and professional development purposes. Detection rules are experimental unless explicitly stated otherwise and should be tested and tuned before deployment in production environments.

Some projects build upon practical training exercises and publicly available security research. Relevant sources are credited within individual project documentation.