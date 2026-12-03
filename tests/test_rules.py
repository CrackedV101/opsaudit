"""Rule engine tests."""

import unittest

from opsaudit.config import DEFAULT_CONFIG, load_config
from opsaudit.models import Disk, LocalUser, Service
from opsaudit.rules import RULES, get_rule, run_rules

from .support import clean_inventory


def rule_ids(findings):
    return [finding.rule_id for finding in findings]


class CleanHostTests(unittest.TestCase):
    def test_baseline_host_has_no_findings(self):
        self.assertEqual(run_rules(clean_inventory(), load_config(None)), [])

    def test_every_rule_has_metadata(self):
        for rule in RULES:
            self.assertTrue(rule.rule_id)
            self.assertTrue(rule.title)
            self.assertIn(rule.severity, ("info", "low", "medium", "high", "critical"))
            self.assertTrue(rule.remediation)

    def test_rule_ids_are_unique(self):
        ids = [rule.rule_id for rule in RULES]
        self.assertEqual(len(ids), len(set(ids)))


class DiskRuleTests(unittest.TestCase):
    def test_medium_below_warning_threshold(self):
        inventory = clean_inventory(disks=[Disk(mount="C:", total_gb=100, free_gb=10)])
        findings = run_rules(inventory, load_config(None))
        self.assertIn("DISK_FREE_LOW", rule_ids(findings))
        self.assertEqual(findings[0].severity, "medium")

    def test_critical_below_critical_threshold(self):
        inventory = clean_inventory(disks=[Disk(mount="C:", total_gb=100, free_gb=2)])
        findings = run_rules(inventory, load_config(None))
        self.assertEqual(findings[0].severity, "critical")

    def test_threshold_is_configurable(self):
        inventory = clean_inventory(disks=[Disk(mount="C:", total_gb=100, free_gb=30)])
        strict = load_config(None)
        strict["thresholds"]["disk_free_pct_warn"] = 40
        self.assertIn("DISK_FREE_LOW", rule_ids(run_rules(inventory, strict)))


class ServiceRuleTests(unittest.TestCase):
    def test_stopped_required_service_is_flagged(self):
        inventory = clean_inventory(
            services=[Service(name="wuauserv", state="Stopped", start_mode="Manual")]
        )
        ids = rule_ids(run_rules(inventory, load_config(None)))
        self.assertIn("REQUIRED_SERVICE_STOPPED", ids)

    def test_disabled_required_service_is_flagged(self):
        inventory = clean_inventory(
            services=[Service(name="LanmanServer", state="Running", start_mode="Disabled")]
        )
        ids = rule_ids(run_rules(inventory, load_config(None)))
        self.assertIn("REQUIRED_SERVICE_DISABLED", ids)

    def test_missing_service_is_treated_as_not_running(self):
        inventory = clean_inventory(services=[])
        ids = rule_ids(run_rules(inventory, load_config(None)))
        self.assertEqual(ids.count("REQUIRED_SERVICE_STOPPED"), 4)


class SecurityRuleTests(unittest.TestCase):
    def test_smb1_is_critical(self):
        findings = run_rules(clean_inventory(smb1_enabled=True), load_config(None))
        self.assertEqual(findings[0].rule_id, "SMB1_ENABLED")
        self.assertEqual(findings[0].severity, "critical")

    def test_firewall_disabled_is_critical(self):
        findings = run_rules(clean_inventory(firewall_enabled=False), load_config(None))
        self.assertEqual(findings[0].rule_id, "FIREWALL_DISABLED")

    def test_antivirus_disabled_is_critical(self):
        findings = run_rules(clean_inventory(defender_enabled=False), load_config(None))
        self.assertIn("ANTIVIRUS_DISABLED", rule_ids(findings))

    def test_stale_signatures(self):
        findings = run_rules(
            clean_inventory(defender_signature_age_days=30), load_config(None)
        )
        self.assertIn("ANTIVIRUS_SIGNATURES_STALE", rule_ids(findings))

    def test_unknown_security_state_is_not_a_finding(self):
        inventory = clean_inventory(
            firewall_enabled=None, defender_enabled=None, bitlocker_enabled=None
        )
        self.assertEqual(run_rules(inventory, load_config(None)), [])


class AccessRuleTests(unittest.TestCase):
    def test_too_many_admins(self):
        inventory = clean_inventory(local_admins=["a", "b", "c", "d"])
        self.assertIn("LOCAL_ADMIN_COUNT", rule_ids(run_rules(inventory, load_config(None))))

    def test_guest_enabled(self):
        inventory = clean_inventory(guest_account_enabled=True)
        self.assertIn("GUEST_ACCOUNT_ENABLED", rule_ids(run_rules(inventory, load_config(None))))

    def test_non_expiring_password_on_enabled_account(self):
        inventory = clean_inventory(
            local_users=[
                LocalUser(name="svc-backup", enabled=True, password_never_expires=True)
            ]
        )
        ids = rule_ids(run_rules(inventory, load_config(None)))
        self.assertIn("ACCOUNT_PASSWORD_NEVER_EXPIRES", ids)

    def test_disabled_account_is_not_flagged(self):
        inventory = clean_inventory(
            local_users=[
                LocalUser(name="old-user", enabled=False, password_never_expires=True)
            ]
        )
        ids = rule_ids(run_rules(inventory, load_config(None)))
        self.assertNotIn("ACCOUNT_PASSWORD_NEVER_EXPIRES", ids)


class PatchingRuleTests(unittest.TestCase):
    def test_pending_reboot(self):
        ids = rule_ids(run_rules(clean_inventory(pending_reboot=True), load_config(None)))
        self.assertIn("PENDING_REBOOT", ids)

    def test_excessive_uptime(self):
        ids = rule_ids(run_rules(clean_inventory(uptime_hours=2000), load_config(None)))
        self.assertIn("UPTIME_EXCESSIVE", ids)


class EngineBehaviourTests(unittest.TestCase):
    def test_findings_are_sorted_worst_first(self):
        inventory = clean_inventory(smb1_enabled=True, uptime_hours=5000)
        severities = [finding.severity for finding in run_rules(inventory, load_config(None))]
        order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        self.assertEqual(severities, sorted(severities, key=lambda item: -order[item]))

    def test_rule_can_be_disabled(self):
        settings = load_config(None)
        settings["rules"] = {"SMB1_ENABLED": {"enabled": False}}
        ids = rule_ids(run_rules(clean_inventory(smb1_enabled=True), settings))
        self.assertNotIn("SMB1_ENABLED", ids)

    def test_severity_can_be_overridden(self):
        settings = load_config(None)
        settings["rules"] = {"SMB1_ENABLED": {"severity": "medium"}}
        findings = run_rules(clean_inventory(smb1_enabled=True), settings)
        self.assertEqual(findings[0].severity, "medium")

    def test_fingerprint_is_stable_across_runs(self):
        inventory = clean_inventory(smb1_enabled=True)
        first = run_rules(inventory, load_config(None))[0]
        second = run_rules(inventory, load_config(None))[0]
        self.assertEqual(first.fingerprint, second.fingerprint)
        self.assertEqual(len(first.fingerprint), 12)

    def test_fingerprint_differs_per_subject(self):
        inventory = clean_inventory(
            disks=[
                Disk(mount="C:", total_gb=100, free_gb=1),
                Disk(mount="D:", total_gb=100, free_gb=1),
            ]
        )
        findings = run_rules(inventory, load_config(None))
        self.assertEqual(len({finding.fingerprint for finding in findings}), 2)

    def test_get_rule_by_id(self):
        self.assertEqual(get_rule("SMB1_ENABLED").category, "security")
        self.assertIsNone(get_rule("NOPE"))

    def test_telemetry_gap_is_reported(self):
        inventory = clean_inventory(collection_errors=["CIM query failed"])
        ids = rule_ids(run_rules(inventory, load_config(None)))
        self.assertIn("TELEMETRY_GAP", ids)

    def test_default_config_is_not_mutated(self):
        settings = load_config(None)
        settings["thresholds"]["max_local_admins"] = 99
        self.assertEqual(DEFAULT_CONFIG["thresholds"]["max_local_admins"], 3)


if __name__ == "__main__":
    unittest.main()
