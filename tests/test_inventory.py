"""Collector parsing tests, run against captured command output."""

import unittest

from opsaudit.inventory import (
    _uptime_hours_from_boot,
    parse_disks,
    parse_firewall,
    parse_linux_collection,
    parse_pending_reboot,
    parse_services,
    parse_simple_records,
    parse_windows_collection,
    to_bool,
)

from .support import WINDOWS_OUTPUT


class RecordParsingTests(unittest.TestCase):
    def test_parse_simple_records_splits_on_blank_lines(self):
        text = "A=1\nB=2\n\nA=3\nB=4\n"
        self.assertEqual(
            parse_simple_records(text),
            [{"A": "1", "B": "2"}, {"A": "3", "B": "4"}],
        )

    def test_parse_simple_records_ignores_comments_and_noise(self):
        text = "# heading\nrandom line\nKey=Value\n"
        self.assertEqual(parse_simple_records(text), [{"Key": "Value"}])

    def test_parse_simple_records_keeps_equals_in_value(self):
        text = "Detail=a=b=c\n"
        self.assertEqual(parse_simple_records(text), [{"Detail": "a=b=c"}])

    def test_to_bool_handles_platform_spellings(self):
        for value in ("True", "true", "1", "On", "enabled", "Running"):
            self.assertIs(to_bool(value), True)
        for value in ("False", "false", "0", "Off", "disabled", "Stopped", ""):
            self.assertIs(to_bool(value), False)
        self.assertIsNone(to_bool("maybe"))


class ServiceAndDiskTests(unittest.TestCase):
    def test_parse_services(self):
        services = parse_services("Name=Spooler\nState=Running\nStartMode=Automatic\n")
        self.assertEqual(len(services), 1)
        self.assertEqual(services[0].name, "Spooler")
        self.assertTrue(services[0].is_running)
        self.assertFalse(services[0].is_disabled)

    def test_parse_services_skips_records_without_a_name(self):
        self.assertEqual(parse_services("State=Running\n"), [])

    def test_parse_disks_calculates_free_percentage(self):
        disks = parse_disks("Mount=D:\nTotalGB=100\nFreeGB=25\n")
        self.assertAlmostEqual(disks[0].free_pct, 25.0)
        self.assertAlmostEqual(disks[0].used_gb, 75.0)

    def test_zero_size_volume_does_not_divide_by_zero(self):
        disks = parse_disks("Mount=Z:\nTotalGB=0\nFreeGB=0\n")
        self.assertEqual(disks[0].free_pct, 0.0)


class FirewallAndRebootTests(unittest.TestCase):
    def test_firewall_true_when_all_profiles_enabled(self):
        text = "Profile=Domain\nEnabled=True\n\nProfile=Private\nEnabled=True\n"
        self.assertIs(parse_firewall(text), True)

    def test_firewall_false_when_any_profile_disabled(self):
        text = "Profile=Domain\nEnabled=True\n\nProfile=Public\nEnabled=False\n"
        self.assertIs(parse_firewall(text), False)

    def test_firewall_ignores_user_account_records(self):
        # Accounts also carry an "Enabled" key; they must not decide the verdict.
        text = "User=Administrator\nEnabled=False\n\nProfile=Domain\nEnabled=True\n"
        self.assertIs(parse_firewall(text), True)

    def test_firewall_unknown_without_profiles(self):
        self.assertIsNone(parse_firewall("User=Administrator\nEnabled=True\n"))

    def test_pending_reboot_any_non_zero_flag(self):
        self.assertIs(parse_pending_reboot("PendingReboot=0\n"), False)
        self.assertIs(parse_pending_reboot("PendingReboot=2\n"), True)
        self.assertIsNone(parse_pending_reboot("nothing here"))

    def test_uptime_from_iso_timestamp(self):
        self.assertGreater(_uptime_hours_from_boot("2020-01-01T00:00:00Z"), 100.0)

    def test_uptime_unknown_timestamp_is_zero(self):
        self.assertEqual(_uptime_hours_from_boot("not a date"), 0.0)


class WindowsCollectionTests(unittest.TestCase):
    def setUp(self):
        self.inventory = parse_windows_collection(WINDOWS_OUTPUT)

    def test_identity_and_platform(self):
        self.assertEqual(self.inventory.hostname, "WKS-0142")
        self.assertEqual(self.inventory.os_family, "windows")
        self.assertEqual(self.inventory.os_build, "22631")

    def test_security_posture_is_parsed(self):
        self.assertIs(self.inventory.smb1_enabled, True)
        self.assertIs(self.inventory.firewall_enabled, False)
        self.assertIs(self.inventory.defender_enabled, False)
        self.assertEqual(self.inventory.defender_signature_age_days, 11)
        self.assertIs(self.inventory.bitlocker_enabled, False)
        self.assertIs(self.inventory.pending_reboot, True)

    def test_guest_account_is_reported_as_disabled(self):
        self.assertIs(self.inventory.guest_account_enabled, False)

    def test_accounts_and_admins(self):
        names = [user.name for user in self.inventory.local_users]
        self.assertIn("Guest", names)
        self.assertIn("CONTOSO\\Domain Admins", self.inventory.local_admins)

    def test_service_lookup_is_case_insensitive(self):
        self.assertIsNotNone(self.inventory.find_service("windefend"))
        self.assertFalse(self.inventory.find_service("wuauserv").is_running)
        self.assertTrue(self.inventory.find_service("wuauserv").is_disabled)

    def test_low_disk_is_visible_to_rules(self):
        self.assertLess(self.inventory.disks[0].free_pct, 5.0)

    def test_round_trip_through_dict(self):
        again = type(self.inventory).from_dict(self.inventory.to_dict())
        self.assertEqual(again.hostname, self.inventory.hostname)
        self.assertEqual(len(again.disks), len(self.inventory.disks))


class LinuxCollectionTests(unittest.TestCase):
    def test_linux_output_parses(self):
        text = (
            "HOSTNAME=web01\nOSFamily=linux\nOSName=Linux\nOSVersion=6.8.0\n"
            "Boot=2024-01-01 00:00:00\n\n"
            "Mount=/\nTotalGB=40\nFreeGB=4\n\n"
            "Name=sshd\nState=active\nStartMode=loaded\n"
        )
        inventory = parse_linux_collection(text)
        self.assertEqual(inventory.hostname, "web01")
        self.assertEqual(inventory.os_family, "linux")
        self.assertEqual(inventory.disks[0].mount, "/")
        self.assertTrue(inventory.find_service("sshd").is_running)


if __name__ == "__main__":
    unittest.main()
