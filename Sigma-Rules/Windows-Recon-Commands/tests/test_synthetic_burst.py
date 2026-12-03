import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from recon_correlation_v2 import (
    load_events,
    deduplicate_events,
    correlate_events,
)


class TestSyntheticBurst(unittest.TestCase):

    def test_direct_net1_contributes_to_second_alert(self):
        xml_file = Path(__file__).resolve().with_name("Windows-Recon-4688.xml")

        self.assertTrue(xml_file.exists(), f"Missing test data: {xml_file}")

        events = load_events(str(xml_file))

        synthetic_events = [
            {
                "time": datetime(2026, 11, 23, 16, 10, 0,
                                 tzinfo=timezone.utc),
                "hostname": "LAB-HOST-01",
                "user": "LabUser",
                "category": "Account Discovery",
                "image": r"C:\Windows\System32\net1.exe",
                "command": r'"C:\Windows\System32\net1.exe" user',
                "parent": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "pid": "0x0000000000000001",
                "parent_pid": "0x0000000000000002",
            },
            {
                "time": datetime(2026, 11, 23, 16, 10, 20,
                                 tzinfo=timezone.utc),
                "hostname": "LAB-HOST-01",
                "user": "LabUser",
                "category": "System Owner/User Discovery",
                "image": r"C:\Windows\System32\whoami.exe",
                "command": r'"C:\Windows\System32\whoami.exe"',
                "parent": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "pid": "0x0000000000000003",
                "parent_pid": "0x0000000000000002",
            },
            {
                "time": datetime(2026, 11, 23, 16, 10, 40,
                                 tzinfo=timezone.utc),
                "hostname": "LAB-HOST-01",
                "user": "LabUser",
                "category": "System Network Configuration Discovery",
                "image": r"C:\Windows\System32\ipconfig.exe",
                "command": r'"C:\Windows\System32\ipconfig.exe"',
                "parent": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "pid": "0x0000000000000004",
                "parent_pid": "0x0000000000000002",
            },
        ]

        events.extend(synthetic_events)
        events.sort(key=lambda event: event["time"])

        unique_events = deduplicate_events(events)
        alerts = correlate_events(unique_events)

        self.assertEqual(len(alerts), 2)

        synthetic_alert = alerts[1]

        self.assertEqual(
            synthetic_alert["categories"],
            {
                "Account Discovery",
                "System Owner/User Discovery",
                "System Network Configuration Discovery",
            },
        )

        self.assertTrue(
            any(event["image"].lower().endswith("\\net1.exe")
                for event in synthetic_alert["events"])
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
