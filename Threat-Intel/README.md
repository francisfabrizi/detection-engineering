# Threat Intelligence Write-ups

Short write-ups of public threat reports, turned into detection ideas. Each one is written in my own words, credits and links the original source, and uses public information only.

These are not threat feeds. Indicators (IP addresses, domains, hashes) are left out. Please refer to the original reports for them.

## Write-ups

| Date | Report | Source | ATT&CK focus | Status |
|---|---|---|---|---|
| 2026-06 | [From Bing Search to Akira Ransomware](2026-06-akira-bumblebee-adaptixc2.md) | The DFIR Report | Discovery, credential access, impact | Draft, ideas untested |
| 2026-11 | [Low-and-Slow Microsoft 365 Password Spray](2026-11-m365-password-spray-fluency.md) | Fluency Security | Credential access | Draft, ideas untested |

## Format

Each write-up contains:

1. A short summary of what the report found
2. The attack chain in brief
3. ATT&CK mapping
4. Detection ideas, linked to rules and playbooks in this repository
5. A testing plan and the limitations
6. A credit and link to the original

## Status

- **Draft:** detection ideas have not been tested.
- **Tested:** ideas have been run against simulated activity in a lab and the results recorded.

## Disclaimer

These write-ups are for education and professional development. They are summaries of other people's research, and the original reports remain the authoritative source.
