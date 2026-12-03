"""Persistence and drift-detection tests."""

import os
import tempfile
import unittest

from opsaudit.config import load_config
from opsaudit.models import AuditResult
from opsaudit.rules import run_rules
from opsaudit.store import Store, diff

from .support import clean_inventory


def build(inventory=None, when="2024-06-01T09:00:00Z"):
    inventory = inventory or clean_inventory()
    return AuditResult(
        inventory=inventory,
        findings=run_rules(inventory, load_config(None)),
        tool_version="test",
        generated_at=when,
    )


class StoreTests(unittest.TestCase):
    def setUp(self):
        handle, self.path = tempfile.mkstemp(suffix=".db")
        os.close(handle)
        os.unlink(self.path)
        self.store = Store(self.path)

    def tearDown(self):
        self.store.close()
        if os.path.exists(self.path):
            os.unlink(self.path)

    def test_record_returns_scan_id(self):
        self.assertEqual(self.store.record(build()), 1)
        self.assertEqual(self.store.record(build()), 2)

    def test_latest_returns_none_on_empty_database(self):
        self.assertIsNone(self.store.latest())

    def test_latest_round_trips_findings(self):
        self.store.record(build(clean_inventory(smb1_enabled=True, firewall_enabled=False)))
        latest = self.store.latest()
        self.assertIsNotNone(latest)
        self.assertEqual(latest.host, "WKS-0142")
        self.assertEqual(len(latest.findings), 2)
        self.assertEqual(latest.worst_severity, "critical")

    def test_inventory_survives_the_round_trip(self):
        self.store.record(build())
        latest = self.store.latest()
        self.assertEqual(latest.inventory.os_family, "windows")
        self.assertEqual(len(latest.inventory.disks), 1)
        self.assertEqual(latest.inventory.disks[0].mount, "C:")

    def test_latest_filters_by_host(self):
        self.store.record(build())
        self.store.record(build(clean_inventory(hostname="SRV-01")))
        self.assertEqual(self.store.latest(hostname="WKS-0142").host, "WKS-0142")
        self.assertEqual(self.store.latest(hostname="SRV-01").host, "SRV-01")

    def test_history_is_newest_first(self):
        self.store.record(build(when="2024-06-01T09:00:00Z"))
        self.store.record(build(when="2024-06-02T09:00:00Z"))
        rows = self.store.history("WKS-0142")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["scanned_at"], "2024-06-02T09:00:00Z")
        self.assertEqual(sum(rows[0]["counts"].values()), 0)

    def test_history_counts_findings(self):
        self.store.record(build(clean_inventory(smb1_enabled=True)))
        rows = self.store.history("WKS-0142")
        self.assertEqual(rows[0]["counts"]["critical"], 1)

    def test_hosts_summary(self):
        self.store.record(build())
        self.store.record(build(clean_inventory(hostname="SRV-01", smb1_enabled=True)))
        hosts = {row["hostname"]: row for row in self.store.hosts()}
        self.assertEqual(set(hosts), {"WKS-0142", "SRV-01"})
        self.assertEqual(hosts["SRV-01"]["worst"], "critical")
        self.assertEqual(hosts["SRV-01"]["finding_count"], 1)

    def test_first_seen_is_preserved_for_a_persistent_finding(self):
        self.store.record(build(clean_inventory(smb1_enabled=True), when="2024-06-01T09:00:00Z"))
        self.store.record(build(clean_inventory(smb1_enabled=True), when="2024-06-08T09:00:00Z"))
        row = self.store.connection.execute(
            "SELECT first_seen, last_seen FROM findings ORDER BY id DESC LIMIT 1"
        ).fetchone()
        self.assertEqual(row["first_seen"], "2024-06-01T09:00:00Z")
        self.assertEqual(row["last_seen"], "2024-06-08T09:00:00Z")

    def test_latest_scan_id(self):
        self.assertEqual(self.store.latest_scan_id(), 0)
        self.store.record(build())
        self.assertEqual(self.store.latest_scan_id(), 1)

    def test_previous_scan_lookup(self):
        self.store.record(build(when="2024-06-01T09:00:00Z"))
        self.store.record(build(when="2024-06-02T09:00:00Z"))
        previous = self.store.previous("WKS-0142", 2)
        self.assertIsNotNone(previous)
        self.assertEqual(previous.generated_at, "2024-06-01T09:00:00Z")

    def test_previous_returns_none_for_first_scan(self):
        self.store.record(build())
        self.assertIsNone(self.store.previous("WKS-0142", 1))


class DiffTests(unittest.TestCase):
    def test_new_finding_is_detected(self):
        old = build()
        new = build(clean_inventory(smb1_enabled=True))
        changes = diff(old, new)
        self.assertEqual(len(changes["new"]), 1)
        self.assertEqual(changes["new"][0]["rule_id"], "SMB1_ENABLED")
        self.assertEqual(changes["resolved"], [])

    def test_resolved_finding_is_detected(self):
        old = build(clean_inventory(smb1_enabled=True))
        new = build()
        changes = diff(old, new)
        self.assertEqual(len(changes["resolved"]), 1)
        self.assertEqual(changes["new"], [])

    def test_unchanged_finding_is_tracked_separately(self):
        old = build(clean_inventory(smb1_enabled=True))
        new = build(clean_inventory(smb1_enabled=True))
        changes = diff(old, new)
        self.assertEqual(len(changes["unchanged"]), 1)

    def test_no_previous_scan_treats_everything_as_new(self):
        changes = diff(None, build(clean_inventory(smb1_enabled=True)))
        self.assertEqual(len(changes["new"]), 1)


if __name__ == "__main__":
    unittest.main()
