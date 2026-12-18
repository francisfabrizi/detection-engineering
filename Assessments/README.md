# Security Assessments

Written security assessment reports, with anything that could identify a person or system removed. Each report states its scope, method and limitations, and says plainly what was and was not tested.

## Reports

| Report | Type | Tools | Status |
|---|---|---|---|
| [Case Study: Pre-launch Security Review of a Client Web App](Web-App-Pre-Launch-Review.md) | Authorised web app security assessment (Dec 2026) | Browser developer tools, manual testing | Published with client permission; all findings fixed and retested |
| [Vulnerability Assessment: Small-Business WordPress Site](Website-Security-Assessment.md) | Non-intrusive vulnerability assessment (Aug 2025) | WPScan, Nikto | Historic; site since decommissioned |
| [Hardening Review: Small-Business WordPress Site](Hardening-Review-WordPress.md) | Hardening review (Dec 2026) | Security-header scan, manual review | 5 findings remediated; CSP in Report-Only |
| [Exposed Backups and Leftover Files: WordPress Site Review](WordPress-Backup-Exposure-Review.md) | Review and hardening of my own business website (Dec 2026) | WPScan, Nikto, nuclei, curl, dig, manual review | 9 findings remediated and verified |

## About these reports

- Assessments are carried out only with the owner's written permission. The WordPress reports above were carried out with the site owner's authorisation, and the exposed-backups review was of my own site.
- Real client work is published only with the client's permission, and only after it has been anonymised.
- Findings from version-based scans are potential issues until confirmed, and the reports say where that applies.

## Disclaimer

These reports are for education and professional development. They reflect the state of a system on the date of testing and do not guarantee that any system is free of vulnerabilities.
