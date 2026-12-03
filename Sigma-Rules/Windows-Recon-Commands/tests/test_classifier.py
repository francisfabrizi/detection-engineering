import sys
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPT_DIR))

from recon_correlation_v2 import classify_event


class TestReconClassifier(unittest.TestCase):

    def test_whoami(self):
        self.assertEqual(
            classify_event(r"C:\Windows\System32\whoami.exe",
                           r'"C:\Windows\System32\whoami.exe"'),
            "System Owner/User Discovery"
        )

    def test_ipconfig(self):
        self.assertEqual(
            classify_event(r"C:\Windows\System32\ipconfig.exe",
                           r'"C:\Windows\System32\ipconfig.exe"'),
            "System Network Configuration Discovery"
        )

    def test_systeminfo(self):
        self.assertEqual(
            classify_event(r"C:\Windows\System32\systeminfo.exe",
                           r'"C:\Windows\System32\systeminfo.exe"'),
            "System Information Discovery"
        )

    def test_net_user(self):
        self.assertEqual(
            classify_event(r"C:\Windows\System32\net.exe",
                           r'"C:\Windows\System32\net.exe" user'),
            "Account Discovery"
        )

    def test_net_localgroup(self):
        self.assertEqual(
            classify_event(r"C:\Windows\System32\net.exe",
                           r'"C:\Windows\System32\net.exe" localgroup'),
            "Permission Groups Discovery"
        )

    def test_net_group(self):
        self.assertEqual(
            classify_event(r"C:\Windows\System32\net.exe",
                           r'"C:\Windows\System32\net.exe" group'),
            "Permission Groups Discovery"
        )

    def test_direct_net1_user(self):
        self.assertEqual(
            classify_event(r"C:\Windows\System32\net1.exe",
                           r'"C:\Windows\System32\net1.exe" user'),
            "Account Discovery"
        )

    def test_direct_net1_localgroup(self):
        self.assertEqual(
            classify_event(r"C:\Windows\System32\net1.exe",
                           r'"C:\Windows\System32\net1.exe" localgroup'),
            "Permission Groups Discovery"
        )

    def test_net_case_insensitive(self):
        self.assertEqual(
            classify_event(r"C:\Windows\System32\NET.EXE",
                           r'"C:\Windows\System32\NET.EXE" USER'),
            "Account Discovery"
        )

    def test_nltest_domain_trusts(self):
        self.assertEqual(
            classify_event(r"C:\Windows\System32\nltest.exe",
                           r'"C:\Windows\System32\nltest.exe" /domain_trusts'),
            "Domain Trust Discovery"
        )

    def test_nltest_dclist(self):
        self.assertEqual(
            classify_event(r"C:\Windows\System32\nltest.exe",
                           r'nltest.exe /dclist'),
            "Domain Trust Discovery"
        )

    def test_net_unrecognised_subcommand(self):
        self.assertIsNone(
            classify_event(r"C:\Windows\System32\net.exe",
                           r'"C:\Windows\System32\net.exe" start')
        )

    def test_nltest_unrecognised_argument(self):
        self.assertIsNone(
            classify_event(r"C:\Windows\System32\nltest.exe",
                           r'nltest.exe /server:DC01')
        )

    def test_unrelated_executable(self):
        self.assertIsNone(
            classify_event(r"C:\Windows\System32\notepad.exe",
                           r'notepad.exe')
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
