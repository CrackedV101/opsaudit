"""Report rendering tests."""

import json
import unittest

from opsaudit.config import load_config
from opsaudit.models import AuditResult
from opsaudit.reports import (
    render_html,
    render_json,
    render_markdown,
    render_text,
    summary_line,
)
from opsaudit.rules import run_rules

from .support import clean_inventory


def result(**overrides):
    inventory = clean_inventory(**overrides)
    return AuditResult(
        inventory=inventory,
        findings=run_rules(inventory, load_config(None)),
        tool_version="1.0.0",
        generated_at="2024-06-01T09:00:00Z",
    )


class TextReportTests(unittest.TestCase):
    def test_clean_host_says_nothing_failed(self):
        text = render_text(result())
        self.assertIn("WKS-0142", text)
        self.assertIn("none", text.lower())

    def test_findings_are_listed_with_remediation(self):
        text = render_text(result(smb1_enabled=True))
        self.assertIn("SMB1_ENABLED", text)
        self.assertIn("Fix:", text)

    def test_collection_gaps_are_surfaced(self):
        text = render_text(result(collection_errors=["CIM query failed"]))
        self.assertIn("CIM query failed", text)

    def test_summary_line(self):
        line = summary_line(result(smb1_enabled=True))
        self.assertIn("WKS-0142", line)
        self.assertIn("critical", line)


class HtmlReportTests(unittest.TestCase):
    def test_html_is_self_contained(self):
        page = render_html(result())
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        self.assertNotIn("http://", page)
        self.assertNotIn("https://", page)

    def test_html_escapes_hostile_subject(self):
        page = render_html(result(disks=[type(clean_inventory().disks[0])(
            mount="<script>alert(1)</script>", total_gb=10, free_gb=0
        )]))
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_html_shows_custom_title_and_organisation(self):
        page = render_html(result(), title="Q3 baseline", organisation="Acme Ltd")
        self.assertIn("Q3 baseline", page)
        self.assertIn("Acme Ltd", page)


class MarkdownAndJsonTests(unittest.TestCase):
    def test_markdown_table_has_a_row_per_finding(self):
        markdown = render_markdown(result(smb1_enabled=True, firewall_enabled=False))
        # Finding rows embed the rule id in backticks; the severity summary table does not.
        rows = [line for line in markdown.splitlines() if "| `" in line]
        self.assertEqual(len(rows), 2)

    def test_json_round_trips(self):
        payload = json.loads(render_json(result(smb1_enabled=True)))
        self.assertEqual(payload["host"], "WKS-0142")
        self.assertEqual(payload["worst_severity"], "critical")
        self.assertEqual(payload["counts"]["critical"], 1)
        again = AuditResult.from_dict(payload)
        self.assertEqual(again.worst_severity, "critical")


if __name__ == "__main__":
    unittest.main()
