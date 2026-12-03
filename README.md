# opsaudit

A dependency-free endpoint compliance auditor for mixed Windows and Linux fleets.

`opsaudit` runs a baseline of 14 infrastructure controls against a host, records
every scan in SQLite, and reports drift between scans. It is built for the
unglamorous part of IT operations: proving that the fleet still matches the
standard, and knowing what changed since last week.

- No third-party dependencies. Standard library only, Python 3.8+.
- Single binary-free install: copy the package, run it.
- Exits non-zero on a policy breach, so it can gate a pipeline.
- Stores history, so a control that quietly regressed does not go unnoticed.

## Why it exists

Most compliance tooling assumes an agent, a cloud subscription, or an internet
connection. Management servers and freshly imaged endpoints often have none of
those. This tool runs from a share, over PSExec or SSH, and writes a database
file you can keep.

The controls are deliberately boring and well understood: SMBv1, BitLocker,
firewall profiles, antivirus state, local administrator sprawl, disk pressure,
pending reboots, stale signatures, service baselines. These are the findings
that actually page someone at 3am.

## Install

```console
git clone https://github.com/CrackedV101/opsaudit.git
cd opsaudit
python -m pip install -e .
```

Or run it without installing:

```console
set PYTHONPATH=src
python -m opsaudit.cli rules
```

## Usage

Audit the local host and print a report:

```console
opsaudit scan
```

Store the scan, and fail the shell when anything high or worse is found:

```console
opsaudit scan --fail-on high --json-summary
```

That last form is what runs in CI or a scheduled task; `$?` / `%ERRORLEVEL%`
carries the verdict.

Write an HTML summary for a change record:

```console
opsaudit scan --format html -o reports/wks-0142.html
```

Review what changed since the previous scan:

```console
opsaudit diff --host WKS-0142
```

List every host that has ever been audited, newest scan only:

```console
opsaudit fleet
```

Show the control baseline:

```console
opsaudit rules
```

### Subcommands

| Command | Purpose |
| --- | --- |
| `scan` | Collect, evaluate, store and report on the local host |
| `report` | Render a stored scan (`--format text\|json\|html\|markdown`) |
| `history` | Scan history for one host |
| `diff` | New, resolved and unchanged findings versus the previous scan |
| `fleet` | Latest state of every host in the database |
| `rules` | The control baseline, with severities and categories |

## Controls

| Rule | Severity | Category |
| --- | --- | --- |
| `SMB1_ENABLED` | critical | security |
| `FIREWALL_DISABLED` | critical | security |
| `ANTIVIRUS_DISABLED` | critical | security |
| `BITLOCKER_DISABLED` | high | security |
| `ANTIVIRUS_SIGNATURES_STALE` | high | security |
| `GUEST_ACCOUNT_ENABLED` | high | access |
| `DISK_FREE_LOW` | high | capacity |
| `REQUIRED_SERVICE_STOPPED` | high | availability |
| `REQUIRED_SERVICE_DISABLED` | high | availability |
| `LOCAL_ADMIN_COUNT` | medium | access |
| `PENDING_REBOOT` | medium | patching |
| `UPTIME_EXCESSIVE` | low | patching |
| `ACCOUNT_PASSWORD_NEVER_EXPIRES` | low | access |
| `TELEMETRY_GAP` | info | operations |

`TELEMETRY_GAP` deserves a note. When the collector cannot read part of a host,
that gap is itself reported. An unassessed host looks clean in a report, and
that is a risk, not a pass.

## Configuration

Thresholds and the service baseline are plain JSON:

```console
opsaudit scan --config config.example.json
```

```json
{
  "thresholds": {
    "disk_free_pct_warn": 15,
    "disk_free_pct_critical": 5,
    "uptime_hours_warn": 720,
    "max_local_admins": 3,
    "signature_age_days_warn": 3
  },
  "required_services": {
    "windows": ["WinDefend", "wuauserv", "EventLog", "LanmanServer"],
    "linux": ["sshd"]
  },
  "rules": {
    "UPTIME_EXCESSIVE": { "severity": "medium" },
    "PENDING_REBOOT": { "enabled": false }
  },
  "fail_on": "high",
  "report": {
    "title": "Endpoint compliance summary",
    "organisation": "Example Ltd"
  }
}
```

Any rule can be disabled or have its severity overridden under `rules` without
touching code. Configuration is merged over the defaults, so a partial file is
valid.

## Design notes

**Parsing is separated from execution.** Collectors shell out to `Get-CimInstance`
and `systemctl`, then hand raw text to pure `parse_*` functions. The awkward
parts — locale, column widths, partial failures — are unit tested against
captured output instead of against a live machine, so the suite runs anywhere.

**Findings are fingerprinted.** Each finding hashes host, rule and subject. That
is what makes `diff` and `first_seen` meaningful: a persistent problem keeps its
identity across scans instead of looking like a new one every week.

**A broken rule never stops the sweep.** If a check raises, it is recorded as an
informational finding and the remaining controls still run. One bad rule should
not blind you to the other thirteen.

**Missing data is never a pass.** Unknown security state is reported through
`TELEMETRY_GAP` rather than silently omitted.

## Development

```console
python -m unittest discover -s tests -t .
```

The suite covers collector parsing, every rule, persistence and drift detection,
and report rendering including HTML escaping.

## Limitations

- Windows collection needs administrative rights for BitLocker and firewall
  state; without them you get `TELEMETRY_GAP` findings, by design.
- macOS uses the portable collector, which records volumes only.
- The tool reads current state. It does not enforce anything, and it is not a
  substitute for a configuration management or MDM platform.

## Licence

MIT. See `LICENSE`.
