# Expected Test Results

## Original Windows Event ID 4688 Dataset

| Metric | Expected result |
|---|---:|
| Raw reconnaissance events | 14 |
| Unique reconnaissance actions | 9 |
| Correlation alerts | 1 |
| Distinct categories in alert | 6 |
| Correlation window | 300 seconds |
| Minimum categories | 3 |

## Synthetic Burst Test

The test adds three synthetic events within 40 seconds:

- Direct `net1.exe user` — Account Discovery
- `whoami.exe` — System Owner/User Discovery
- `ipconfig.exe` — System Network Configuration Discovery

| Metric | Expected result |
|---|---:|
| Total correlation alerts | 2 |
| Original dataset alerts | 1 |
| Synthetic burst alerts | 1 |
| Direct `net1.exe` retained | Yes |

## Automated Test Results

- Classifier tests: 14 passed
- Synthetic burst tests: 1 passed

## Validation Scope

The Python implementation was tested against the Windows Event ID 4688 XML dataset.

The SPL, Microsoft Sentinel KQL and Elastic implementations have not yet been executed against this dataset. Their validation remains outstanding.
