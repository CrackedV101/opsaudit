"""Report renderers.

Two audiences, two formats: operators read the text report in a terminal or a
change ticket, managers read the HTML summary in a browser. Both come from the
same AuditResult, so the numbers can never drift apart.
"""

from __future__ import annotations

import html
from typing import Any, Dict, Iterable, List, Optional

from .models import AuditResult, Finding, SEVERITIES, severity_rank

ACTION_PLAN = {
    "critical": "Fix today. These are active exposures or outages.",
    "high": "Fix this week. Schedule work against the owning team.",
    "medium": "Fix this sprint. Track alongside other hygiene work.",
    "low": "Fix opportunistically, or raise an exception with a review date.",
    "info": "No action needed; recorded for completeness.",
}


def _width(text: str, limit: int) -> str:
    text = " ".join(str(text).split())
    if len(text) <= limit:
        return text
    return text[: max(limit - 1, 1)] + "…"


def summary_line(result: AuditResult) -> str:
    counts = result.counts()
    parts = [f"{counts[severity]} {severity}" for severity in reversed(SEVERITIES) if counts[severity]]
    body = ", ".join(parts) if parts else "no findings"
    return f"{result.host}: {body} (worst: {result.worst_severity})"


def render_text(result: AuditResult, width: int = 100) -> str:
    """Plain-text report suitable for a terminal, log or ticket comment."""
    lines: List[str] = []
    rule = "=" * min(width, 78)
    inventory = result.inventory
    lines.append(rule)
    lines.append(f"Host audit report: {result.host}")
    lines.append(rule)
    lines.append(f"Generated : {result.generated_at}")
    if result.tool_version:
        lines.append(f"Tool      : {result.tool_version}")
    lines.append(
        f"Platform  : {inventory.os_name or inventory.os_family} "
        f"{inventory.os_version} (build {inventory.os_build or 'n/a'})"
    )
    if inventory.uptime_hours:
        lines.append(f"Uptime    : {inventory.uptime_hours / 24.0:.1f} days")
    if inventory.disks:
        volumes = ", ".join(
            f"{disk.mount} {disk.free_pct:.0f}% free" for disk in inventory.disks
        )
        lines.append(f"Volumes   : {volumes}")
    if inventory.services:
        running = sum(1 for service in inventory.services if service.is_running)
        lines.append(f"Services  : {running}/{len(inventory.services)} running")
    if inventory.local_admins:
        lines.append(f"Admins    : {', '.join(sorted(inventory.local_admins))}")
    lines.append("")

    counts = result.counts()
    lines.append("Findings by severity")
    for severity in reversed(SEVERITIES):
        if counts[severity]:
            lines.append(f"  {severity:<9} {counts[severity]:>3}")
    if not result.findings:
        lines.append("  none — every configured control passed")
    lines.append("")

    if result.findings:
        lines.append("Findings")
        lines.append("-" * min(width, 78))
        for index, finding in enumerate(result.findings, start=1):
            subject = f" [{finding.subject}]" if finding.subject else ""
            lines.append(
                f"{index:>2}. {finding.severity.upper():<8} {finding.rule_id}{subject}"
            )
            lines.append(f"    {_width(finding.detail, width)}")
            if finding.remediation:
                lines.append(f"    Fix: {_width(finding.remediation, width)}")
        lines.append("")

    categories = _category_counts(result.findings)
    if categories:
        lines.append("By category")
        for category, count in sorted(categories.items(), key=lambda item: (-item[1], item[0])):
            lines.append(f"  {category:<14} {count:>3}")
        lines.append("")

    worst = result.worst_severity
    if worst in ACTION_PLAN:
        lines.append(f"Recommended focus: {ACTION_PLAN[worst]}")
    if inventory.collection_errors:
        lines.append("")
        lines.append("Collection gaps (investigate before trusting this report):")
        for error in inventory.collection_errors:
            lines.append(f"  - {error}")
    return "\n".join(lines) + "\n"


def _category_counts(findings: Iterable[Finding]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for finding in findings:
        counts[finding.category] = counts.get(finding.category, 0) + 1
    return counts


def render_markdown(result: AuditResult) -> str:
    """Markdown report, useful for wiki pages and pull request summaries."""
    inventory = result.inventory
    lines = [
        f"# Host audit: {result.host}",
        "",
        f"- Generated: {result.generated_at}",
        f"- Platform: {inventory.os_name or inventory.os_family} {inventory.os_version}",
        f"- Worst severity: **{result.worst_severity}**",
        "",
        "| Severity | Count |",
        "| --- | --- |",
    ]
    counts = result.counts()
    for severity in reversed(SEVERITIES):
        lines.append(f"| {severity} | {counts[severity]} |")

    lines.extend(["", "## Findings", ""])
    if not result.findings:
        lines.append("No findings. Every configured control passed.")
    else:
        lines.append("| Severity | Rule | Subject | Detail |")
        lines.append("| --- | --- | --- | --- |")
        for finding in result.findings:
            lines.append(
                "| {severity} | `{rule}` | {subject} | {detail} |".format(
                    severity=finding.severity,
                    rule=finding.rule_id,
                    subject=_md(finding.subject),
                    detail=_md(finding.detail),
                )
            )
    return "\n".join(lines) + "\n"


def _md(text: str) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


def render_html(result: AuditResult, title: Optional[str] = None, organisation: str = "") -> str:
    """Self-contained HTML summary with no external assets."""
    inventory = result.inventory
    counts = result.counts()
    heading = title or f"Host audit: {result.host}"

    tiles = []
    for severity in reversed(SEVERITIES):
        tiles.append(
            f'<div class="tile sev-{severity}"><span class="n">{counts[severity]}</span>'
            f'<span class="l">{severity}</span></div>'
        )

    rows = []
    for finding in result.findings:
        rows.append(
            "<tr class='sev-{sev}'>"
            "<td><span class='pill sev-{sev}'>{sev}</span></td>"
            "<td><code>{rule}</code><div class='title'>{title}</div></td>"
            "<td>{subject}</td>"
            "<td>{detail}<div class='fix'>{fix}</div></td>"
            "</tr>".format(
                sev=html.escape(finding.severity),
                rule=html.escape(finding.rule_id),
                title=html.escape(finding.title),
                subject=html.escape(finding.subject),
                detail=html.escape(finding.detail),
                fix=html.escape(finding.remediation),
            )
        )
    if not rows:
        rows.append("<tr><td colspan='4' class='ok'>No findings — every configured control passed.</td></tr>")

    volumes = "".join(
        f"<li>{html.escape(disk.mount)} — {disk.free_gb:.1f} GB free of "
        f"{disk.total_gb:.1f} GB ({disk.free_pct:.0f}%)</li>"
        for disk in inventory.disks
    ) or "<li>No volumes reported</li>"

    errors = ""
    if inventory.collection_errors:
        items = "".join(f"<li>{html.escape(item)}</li>" for item in inventory.collection_errors)
        errors = f"<div class='warn'><strong>Collection gaps</strong><ul>{items}</ul></div>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(heading)}</title>
<style>
:root {{ --bg:#f6f7f9; --card:#fff; --ink:#1b2430; --muted:#66707d; --line:#e3e7ec;
  --critical:#b3261e; --high:#d9480f; --medium:#b98900; --low:#2f6f4f; --info:#3d5a80; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; padding:32px; background:var(--bg); color:var(--ink);
  font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }}
.wrap {{ max-width:1080px; margin:0 auto; }}
header {{ margin-bottom:24px; }}
h1 {{ font-size:24px; margin:0 0 4px; }}
.meta {{ color:var(--muted); font-size:13px; }}
.tiles {{ display:flex; gap:12px; flex-wrap:wrap; margin:20px 0; }}
.tile {{ background:var(--card); border:1px solid var(--line); border-radius:10px;
  padding:14px 18px; min-width:104px; border-top:3px solid var(--line); }}
.tile .n {{ display:block; font-size:26px; font-weight:650; line-height:1.1; }}
.tile .l {{ color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.06em; }}
.tile.sev-critical {{ border-top-color:var(--critical); }}
.tile.sev-high {{ border-top-color:var(--high); }}
.tile.sev-medium {{ border-top-color:var(--medium); }}
.tile.sev-low {{ border-top-color:var(--low); }}
.tile.sev-info {{ border-top-color:var(--info); }}
section {{ background:var(--card); border:1px solid var(--line); border-radius:12px;
  padding:20px; margin-bottom:20px; }}
h2 {{ font-size:15px; text-transform:uppercase; letter-spacing:.06em;
  color:var(--muted); margin:0 0 14px; }}
table {{ width:100%; border-collapse:collapse; font-size:14px; }}
th {{ text-align:left; font-size:12px; text-transform:uppercase; letter-spacing:.05em;
  color:var(--muted); border-bottom:1px solid var(--line); padding:8px 10px; }}
td {{ padding:12px 10px; border-bottom:1px solid var(--line); vertical-align:top; }}
tr:last-child td {{ border-bottom:none; }}
code {{ font:12px/1.4 ui-monospace,SFMono-Regular,Consolas,monospace; color:var(--muted); }}
.title {{ font-weight:600; margin-top:2px; }}
.fix {{ color:var(--muted); font-size:12px; margin-top:4px; }}
.pill {{ display:inline-block; padding:2px 9px; border-radius:999px; font-size:11px;
  font-weight:700; text-transform:uppercase; letter-spacing:.04em; color:#fff; }}
.pill.sev-critical {{ background:var(--critical); }}
.pill.sev-high {{ background:var(--high); }}
.pill.sev-medium {{ background:var(--medium); }}
.pill.sev-low {{ background:var(--low); }}
.pill.sev-info {{ background:var(--info); }}
.ok {{ text-align:center; color:var(--low); padding:24px; }}
.warn {{ border-left:3px solid var(--medium); background:#fff9e8; padding:12px 16px;
  border-radius:6px; margin-top:16px; font-size:13px; }}
.warn ul {{ margin:6px 0 0 18px; padding:0; }}
ul {{ margin:0; padding-left:18px; }}
footer {{ color:var(--muted); font-size:12px; text-align:center; margin-top:28px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>{html.escape(heading)}</h1>
    <div class="meta">
      {html.escape(organisation) + ' &middot; ' if organisation else ''}
      Generated {html.escape(result.generated_at)}
      &middot; {html.escape(inventory.os_name or inventory.os_family)}
      {html.escape(inventory.os_version)}
      &middot; worst severity <strong>{html.escape(result.worst_severity)}</strong>
    </div>
  </header>

  <div class="tiles">{''.join(tiles)}</div>

  <section>
    <h2>Findings</h2>
    <table>
      <thead><tr><th>Severity</th><th>Control</th><th>Subject</th><th>Evidence and remediation</th></tr></thead>
      <tbody>{''.join(rows)}</tbody>
    </table>
    {errors}
  </section>

  <section>
    <h2>Host detail</h2>
    <ul>{volumes}</ul>
  </section>

  <footer>Audit tool {html.escape(result.tool_version)} · standards baseline report</footer>
</div>
</body>
</html>
"""


def render_json(result: AuditResult) -> str:
    from .models import dumps

    return dumps(result.to_dict())
