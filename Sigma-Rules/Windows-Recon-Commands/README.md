# Windows Reconnaissance Behavioural Detection

## 1. Overview

This project demonstrates the development of a Windows reconnaissance detection using Sigma, Python and SIEM-specific query languages.

The detection identifies execution of commonly abused Windows utilities associated with user enumeration, system discovery, network discovery and Active Directory reconnaissance.

The project separates detection into two layers:

1. **Event-level detection:** identifies individual reconnaissance commands.
2. **Behavioural correlation:** groups reconnaissance activity by hostname and username to identify multiple discovery techniques within a defined time window.

Implementations and supporting files are provided for:

- Sigma
- Python behavioural correlation
- Splunk
- Microsoft Sentinel
- Elastic Security

The Python implementation is currently the validated behavioural correlation reference.

## 2. Detection Objectives

The detection focuses on the following Windows utilities:

| Command | Detection purpose |
|---|---|
| `whoami.exe` | Identify the current user and security context |
| `ipconfig.exe` | Discover network configuration |
| `systeminfo.exe` | Gather operating system and system information |
| `net.exe` | Enumerate users and groups |
| `net1.exe` | Enumerate users and groups |
| `nltest.exe` | Discover Active Directory domain information and domain controllers |

### Command-line conditions

**net.exe and net1.exe**

- `user`
- `group`
- `localgroup`

**nltest.exe**

- `/domain_trusts`
- `/trusted_domains`
- `/dclist`
- `/dsgetdc:`

The Python implementation uses token-based command-line classification for `net.exe` and `net1.exe`.

## 3. MITRE ATT&CK Mapping

| Technique | Name | Detection coverage |
|---|---|---|
| T1033 | System Owner/User Discovery | `whoami.exe` |
| T1016 | System Network Configuration Discovery | `ipconfig.exe` |
| T1082 | System Information Discovery | `systeminfo.exe` |
| T1087 | Account Discovery | `net user`, `net1 user` |
| T1069 | Permission Groups Discovery | `net group`, `net localgroup` |
| T1482 | Domain Trust Discovery | `nltest /domain_trusts`, `/trusted_domains` |
| T1018 | Remote System Discovery | `nltest /dclist`, `/dsgetdc:` |

Reference: https://attack.mitre.org/

## 4. Detection Architecture

### Layer 1: Event-level detection

The Sigma rule identifies individual process creation events associated with reconnaissance activity.

**File:**

`sigma/windows-recon-commands.yml`

Log source:

- Product: Windows
- Category: Process Creation

The rule includes selections for reconnaissance binaries, `net.exe`, direct `net1.exe` execution and `nltest.exe`.

A parent-process filter is included to exclude `net1.exe` child executions associated with `net.exe`.

The Sigma rule has passed `sigma check`:

- Errors: 0
- Condition errors: 0
- Issues: 0

**Field mapping consideration:** The Windows XML export uses `ParentProcessName`. The Sigma rule uses the normalised `ParentImage` field. The mapping must be confirmed in the target backend before relying on this filter.

Sigma is used for event-level detection. It does not implement the behavioural correlation described below.

### Layer 2: Python behavioural correlation

The Python implementation processes Windows Event ID 4688 XML process creation data.

**Script:** `recon_correlation_v2.py`

Correlation parameters:

| Parameter | Value |
|---|---|
| Grouping fields | Hostname and username |
| Window type | Sliding |
| Window duration | 300 seconds |
| Minimum distinct categories | 3 |
| net.exe/net1.exe child suppression | PID relationship and maximum 1-second difference |

The implementation classifies reconnaissance events into six categories:

- System Owner/User Discovery
- System Network Configuration Discovery
- System Information Discovery
- Account Discovery
- Permission Groups Discovery
- Domain Trust Discovery

The deduplication logic suppresses a `net1.exe` event when its parent PID matches a recorded `net.exe` process on the same host and the execution time difference is no more than one second.

Direct `net1.exe` executions are retained.

## 5. Validation and Test Results

### Anonymised Windows Event ID 4688 test dataset

The Python implementation was executed against an anonymised XML dataset containing 14 selected reconnaissance events extracted from a larger 302-event Windows Security log export.

Hostname, username and SID values have been anonymised.

| Metric | Result |
|---|---:|
| Raw reconnaissance events | 14 |
| Unique reconnaissance actions | 9 |
| Correlation alerts | 1 |
| Distinct categories in alert | 6 |
| Correlation window | 300 seconds |

The nine unique actions were classified successfully. Five `net1.exe` child events were suppressed through PID-based deduplication.

The resulting alert contained six distinct reconnaissance categories within the five-minute window.

### Synthetic burst test

A separate test adds three synthetic events within 40 seconds:

| Event | Category |
|---|---|
| Direct `net1.exe user` | Account Discovery |
| `whoami.exe` | System Owner/User Discovery |
| `ipconfig.exe` | System Network Configuration Discovery |

The test verifies that direct `net1.exe` execution survives deduplication and contributes to a second correlation alert.

Expected result:

- Original dataset: 1 alert
- Synthetic burst: 1 additional alert
- Combined result: 2 alerts

### Automated tests

| Test | Result |
|---|---:|
| Classifier edge-case tests | 14 passed |
| Synthetic burst test | 1 passed |
| Python syntax compilation | Passed |
| Sigma validation | 0 errors, 0 condition errors, 0 issues |

Test files:

- `tests/test_classifier.py`
- `tests/test_synthetic_burst.py`
- `tests/expected_results.md`

## 6. SIEM Implementations

Platform-specific event-level queries are provided in the following locations:

| Platform | File |
|---|---|
| Splunk SPL | `spl/windows-recon-commands.spl` |
| Splunk Security | `spl/windows-recon-commands-security.spl` |
| Splunk Sigma conversion output | `splunk/splunk-output.txt` |
| Microsoft Sentinel | `sentinel/windows-recon-commands.kql` |
| Elastic Security | `elastic/windows-recon-commands.kql` |

The event-level implementations cover the six reconnaissance categories and include direct `net1.exe` execution.

The Sigma-to-Splunk conversion also includes a parent-process exclusion for `net1.exe` events launched by `net.exe`. The effectiveness of this exclusion depends on the available CIM field mappings.

These files currently provide event-level detection logic. Behavioural correlation remains implemented and tested only in Python.

The following behavioural correlation requirements remain to be implemented and validated in each SIEM:

- Group events by hostname and username.
- Apply a five-minute sliding window.
- Require at least three distinct reconnaissance categories.
- Suppress duplicate `net1.exe` child events using reliable parent-child process relationships.
- Preserve direct `net1.exe` execution.

**Validation limitation:** The SPL, Microsoft Sentinel KQL and Elastic implementations have not yet been executed against the Windows Event ID 4688 test dataset. The Python results must not be interpreted as validation of those platform-specific queries.

## 7. Known Detection Gap: Low-and-Slow Reconnaissance

The original dataset contains a second reconnaissance burst approximately 24 minutes after the first.

This later activity contains only two distinct reconnaissance categories. It therefore does not meet the current requirement of at least three categories within a five-minute window.

The activity does not generate a correlation alert.

This is a known limitation of the current correlation strategy. Potential future improvements include:

- Longer correlation horizons.
- Secondary low-severity detections for repeated reconnaissance.
- Risk scoring across multiple time windows.
- Additional context from process ancestry and user activity.

## 8. Validation Status

| Component | Status | Notes |
|---|---|---|
| Python classifier | Validated | 14 automated tests passed |
| Python deduplication and correlation | Validated | Original XML produced one alert |
| Synthetic direct net1.exe burst | Validated | Second alert successfully generated |
| Python syntax | Validated | Compilation passed |
| Sigma syntax | Validated | No validation issues |
| Sigma parent-field mapping | Pending | Confirm backend mapping for `ParentImage` |
| Splunk event-level query | Pending | Syntax and data validation required |
| Splunk behavioural correlation | Pending | Not yet implemented |
| Sentinel event-level query | Pending | Not yet executed against dataset |
| Sentinel behavioural correlation | Pending | Not yet implemented |
| Elastic event-level query | Pending | Not yet executed against dataset |
| Elastic behavioural correlation | Pending | Not yet implemented |
| Test-data privacy review | Pending | Complete before committing exported data |

## 9. Project Structure

Windows-Recon-Commands/
├── README.md
├── recon_correlation_v2.py
├── sigma/
│   └── windows-recon-commands.yml
├── spl/
│   ├── windows-recon-commands.spl
│   └── windows-recon-commands-security.spl
├── splunk/
│   └── splunk-output.txt
├── sentinel/
│   └── windows-recon-commands.kql
├── elastic/
│   └── windows-recon-commands.kql
└── tests/
    ├── Windows-Recon-4688.xml
    ├── test_classifier.py
    ├── test_synthetic_burst.py
    └── expected_results.md
