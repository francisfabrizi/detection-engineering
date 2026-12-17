# Playbooks

Reference triage playbooks that sit alongside the detections in this repository. Each one explains what an alert means, what to check, when to escalate and what the limits are.

They are written generically from public frameworks and common log sources, with fictional examples. They are not procedures from any organisation.

## Playbooks

| Playbook | Linked detection | ATT&CK | Status |
|---|---|---|---|
| [Windows Reconnaissance Triage](Windows-Recon-Triage.md) | [Windows Reconnaissance Commands](../Sigma-Rules/Windows-Recon-Commands/README.md) | T1033, T1016, T1082, T1087, T1069, T1482, T1018 | Draft, SPL tested |
| [Password Spraying Triage](Password-Spraying-Triage.md) | Planned | T1110.003 | Draft, partly tested |

## Structure

Each playbook contains:

1. Purpose and trigger
2. Triage questions
3. Queries (KQL and SPL)
4. Decision guide
5. Escalation and containment
6. Known false positives
7. Limitations and references

## Status

- **Draft:** queries have not yet been run against lab data.
- **Draft, SPL tested:** the Splunk queries have been run against simulated activity in a lab and the results recorded. The KQL queries have not been run.
- **Draft, partly tested:** some queries have been run against simulated activity in a lab. The playbook lists which ones.
- **Tested:** all queries have been run against simulated activity in a lab and the results recorded.

## Disclaimer

These playbooks are for education and professional development. Adapt them to your own environment, tools and policies before any real use.
