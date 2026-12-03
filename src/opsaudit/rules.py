"""The rule engine.

Every check is a small function that yields :class:`Hit` tuples. The engine
stamps each hit with the rule metadata, host name and remediation guidance, so
report renderers never need to know about individual rules.

Adding a rule means writing one decorated function; nothing else has to change.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, NamedTuple, Optional

from .config import required_services, threshold
from .models import Finding, HostInventory, severity_rank, severity_rank_key


class Hit(NamedTuple):
    """A single positive match produced by a rule check."""

    subject: str = ""
    detail: str = ""
    severity: Optional[str] = None


@dataclass
class Rule:
    """Metadata plus the callable that evaluates one compliance check."""

    rule_id: str
    title: str
    severity: str
    category: str
    remediation: str
    description: str = ""
    check: Callable[[HostInventory, Dict[str, Any]], Iterable[Hit]] = field(
        repr=False, default=lambda inventory, config: []
    )


RULES: List[Rule] = []


def rule(
    rule_id: str,
    title: str,
    severity: str,
    category: str,
    remediation: str,
    description: str = "",
) -> Callable[[Callable[[HostInventory, Dict[str, Any]], Iterable[Hit]]], Callable]:
    """Register a check function as a rule."""

    def register(func: Callable[[HostInventory, Dict[str, Any]], Iterable[Hit]]) -> Callable:
        RULES.append(
            Rule(
                rule_id=rule_id,
                title=title,
                severity=severity,
                category=category,
                remediation=remediation,
                description=description or title,
                check=func,
            )
        )
        return func

    return register


def rule_settings(config: Dict[str, Any], rule_id: str) -> Dict[str, Any]:
    """Per-rule overrides from configuration (enable/disable, severity)."""
    rules_config = config.get("rules") or {}
    settings = rules_config.get(rule_id) or {}
    return settings if isinstance(settings, dict) else {}


def get_rule(rule_id: str) -> Optional[Rule]:
    for candidate in RULES:
        if candidate.rule_id == rule_id:
            return candidate
    return None


def run_rules(inventory: HostInventory, config: Optional[Dict[str, Any]] = None) -> List[Finding]:
    """Evaluate every enabled rule and return findings, worst first."""
    config = config or {}
    findings: List[Finding] = []
    for current in RULES:
        settings = rule_settings(config, current.rule_id)
        if settings.get("enabled") is False:
            continue
        # An explicit severity in configuration wins over the rule default and
        # over whatever severity the check itself decided to report.
        override = settings.get("severity")
        severity = str(override or current.severity).lower()
        try:
            hits = list(current.check(inventory, config) or [])
        except Exception as exc:  # a broken rule must never stop the sweep
            hits = [Hit(subject="", detail=f"rule evaluation failed: {exc}", severity="info")]
        for hit in hits:
            findings.append(
                Finding(
                    rule_id=current.rule_id,
                    severity=severity_rank_key(override or hit.severity or severity),
                    title=current.title,
                    host=inventory.hostname,
                    subject=hit.subject,
                    detail=hit.detail,
                    remediation=current.remediation,
                    category=current.category,
                )
            )
    findings.sort(key=lambda item: (-severity_rank(item.severity), item.rule_id, item.subject))
    return findings


@rule(
    rule_id="DISK_FREE_LOW",
    title="Disk free space below threshold",
    severity="high",
    category="capacity",
    remediation=(
        "Clear temp and log files, archive old data, extend the volume, or raise a "
        "capacity request before the volume fills."
    ),
    description="Flags volumes below the configured free-space warning or critical percentage.",
)
def check_disk_free(inventory: HostInventory, config: Dict[str, Any]) -> Iterable[Hit]:
    warn = threshold(config, "disk_free_pct_warn")
    crit = threshold(config, "disk_free_pct_critical")
    for disk in inventory.disks:
        free_pct = disk.free_pct
        if free_pct >= warn:
            continue
        severity = "critical" if free_pct < crit else "medium"
        detail = (
            f"{disk.mount}: {disk.free_gb:.1f} GB free of {disk.total_gb:.1f} GB "
            f"({free_pct:.1f}% free)"
        )
        yield Hit(subject=disk.mount, detail=detail, severity=severity)


@rule(
    rule_id="REQUIRED_SERVICE_STOPPED",
    title="Required service is not running",
    severity="high",
    category="availability",
    remediation=(
        "Start the service, confirm the dependency chain and review System and "
        "Application logs for the stop reason."
    ),
    description="Checks the configured baseline service list for anything not in a running state.",
)
def check_required_service_stopped(inventory: HostInventory, config: Dict[str, Any]) -> Iterable[Hit]:
    for name in required_services(config, inventory.os_family):
        service = inventory.find_service(name)
        if service is None:
            # A baseline service that is not installed is still missing coverage.
            yield Hit(subject=name, detail=f"{name} is not installed on this host", severity="high")
            continue
        if service.is_running:
            continue
        yield Hit(subject=service.name, detail=f"{service.name} is {service.state}", severity="high")


@rule(
    rule_id="REQUIRED_SERVICE_DISABLED",
    title="Required service is set to disabled",
    severity="high",
    category="availability",
    remediation=(
        "Reset the startup type to Automatic or Manual per the build standard, "
        "then restart the service."
    ),
    description=(
        "Catches services that will not return after a reboot because their "
        "startup type is Disabled."
    ),
)
def check_required_service_disabled(inventory: HostInventory, config: Dict[str, Any]) -> Iterable[Hit]:
    for name in required_services(config, inventory.os_family):
        service = inventory.find_service(name)
        if service is None or not service.is_disabled:
            continue
        yield Hit(
            subject=service.name,
            detail=f"{service.name} startup type is {service.start_mode}",
            severity="high",
        )


@rule(
    rule_id="PENDING_REBOOT",
    title="Host is pending a reboot",
    severity="medium",
    category="patching",
    remediation="Schedule a maintenance window, reboot the host and confirm the pending-reboot flags clear.",
    description="Detects servicing and Windows Update reboot flags left on the host.",
)
def check_pending_reboot(inventory: HostInventory, config: Dict[str, Any]) -> Iterable[Hit]:
    if inventory.pending_reboot:
        yield Hit(subject="reboot", detail="Pending reboot flags are set", severity="medium")


@rule(
    rule_id="UPTIME_EXCESSIVE",
    title="Uptime suggests patching is overdue",
    severity="low",
    category="patching",
    remediation="Verify the patch rings are reaching this host and schedule a reboot cycle.",
    description=(
        "Hosts running longer than the configured uptime window rarely have "
        "current kernel or OS patches."
    ),
)
def check_uptime(inventory: HostInventory, config: Dict[str, Any]) -> Iterable[Hit]:
    limit = threshold(config, "uptime_hours_warn")
    if limit <= 0 or inventory.uptime_hours <= limit:
        return
    days = inventory.uptime_hours / 24.0
    detail = f"Up {days:.1f} days ({inventory.uptime_hours:.0f} h), threshold {limit / 24.0:.0f} days"
    yield Hit(subject="uptime", detail=detail, severity="low")


@rule(
    rule_id="LOCAL_ADMIN_COUNT",
    title="Too many local administrators",
    severity="medium",
    category="access",
    remediation=(
        "Remove standing local admin rights, move staff to a privileged access "
        "workstation model, and document any break-glass accounts."
    ),
    description=(
        "Excessive local administrators is the most common privilege escalation "
        "path in a Windows estate."
    ),
)
def check_local_admin_count(inventory: HostInventory, config: Dict[str, Any]) -> Iterable[Hit]:
    limit = int(threshold(config, "max_local_admins") or 0)
    admins = [name for name in inventory.local_admins if name]
    if limit <= 0 or len(admins) <= limit:
        return
    detail = f"{len(admins)} local administrators (limit {limit}): {', '.join(sorted(admins))}"
    yield Hit(subject="administrators", detail=detail, severity="medium")


@rule(
    rule_id="ACCOUNT_PASSWORD_NEVER_EXPIRES",
    title="Enabled local account has a non-expiring password",
    severity="low",
    category="access",
    remediation=(
        "Enable password expiry for interactive accounts or confirm the account is "
        "a documented service account with a vaulted password."
    ),
    description="Flags enabled local accounts configured with PasswordNeverExpires.",
)
def check_password_never_expires(inventory: HostInventory, config: Dict[str, Any]) -> Iterable[Hit]:
    for user in inventory.local_users:
        if user.enabled is False or not user.password_never_expires:
            continue
        yield Hit(subject=user.name, detail=f"{user.name} never expires its password", severity="low")


@rule(
    rule_id="GUEST_ACCOUNT_ENABLED",
    title="Guest account is enabled",
    severity="high",
    category="access",
    remediation="Disable the Guest account and confirm no shares or applications depend on anonymous access.",
    description="An enabled Guest account allows unauthenticated local access.",
)
def check_guest_account(inventory: HostInventory, config: Dict[str, Any]) -> Iterable[Hit]:
    if inventory.guest_account_enabled:
        yield Hit(subject="Guest", detail="The Guest account is enabled", severity="high")


@rule(
    rule_id="SMB1_ENABLED",
    title="SMBv1 protocol is enabled",
    severity="critical",
    category="security",
    remediation=(
        "Remove the SMBv1 feature, confirm no legacy device still requires it, and "
        "document any approved exception."
    ),
    description="SMBv1 is deprecated and was the transport for WannaCry and NotPetya.",
)
def check_smb1(inventory: HostInventory, config: Dict[str, Any]) -> Iterable[Hit]:
    if inventory.smb1_enabled:
        yield Hit(subject="SMBv1", detail="SMBv1 is enabled", severity="critical")


@rule(
    rule_id="FIREWALL_DISABLED",
    title="Host firewall profile is disabled",
    severity="critical",
    category="security",
    remediation=(
        "Re-enable the firewall profile through Group Policy and check change "
        "history for who disabled it."
    ),
    description="A disabled firewall profile exposes every listening service to the network.",
)
def check_firewall(inventory: HostInventory, config: Dict[str, Any]) -> Iterable[Hit]:
    if inventory.firewall_enabled is False:
        yield Hit(subject="firewall", detail="At least one firewall profile is disabled", severity="critical")


@rule(
    rule_id="ANTIVIRUS_DISABLED",
    title="Antivirus protection is not active",
    severity="critical",
    category="security",
    remediation=(
        "Restart the endpoint protection service, verify licensing and confirm "
        "real-time protection is on."
    ),
    description="Real-time protection being off leaves the host relying on detection after the fact.",
)
def check_antivirus(inventory: HostInventory, config: Dict[str, Any]) -> Iterable[Hit]:
    if inventory.defender_enabled is False:
        yield Hit(
            subject="antivirus",
            detail="Antivirus real-time protection reports as disabled",
            severity="critical",
        )


@rule(
    rule_id="ANTIVIRUS_SIGNATURES_STALE",
    title="Antivirus signatures are out of date",
    severity="high",
    category="security",
    remediation=(
        "Force a signature update, then confirm the update source and proxy "
        "configuration are reachable."
    ),
    description="Signature age beyond the configured window means recent threats are not covered.",
)
def check_signatures(inventory: HostInventory, config: Dict[str, Any]) -> Iterable[Hit]:
    limit = threshold(config, "signature_age_days_warn")
    age = inventory.defender_signature_age_days
    if age is None or limit <= 0 or age <= limit:
        return
    detail = f"Signatures are {age} days old (limit {limit:.0f})"
    yield Hit(subject="signatures", detail=detail, severity="high")


@rule(
    rule_id="BITLOCKER_DISABLED",
    title="System volume encryption is off",
    severity="high",
    category="security",
    remediation=(
        "Enable BitLocker on the OS volume, escrow the recovery key in AD or "
        "Intune, and confirm compliance reporting."
    ),
    description="Unencrypted endpoints leak data when a laptop is lost or stolen.",
)
def check_bitlocker(inventory: HostInventory, config: Dict[str, Any]) -> Iterable[Hit]:
    if inventory.bitlocker_enabled is False:
        yield Hit(
            subject="bitlocker",
            detail="BitLocker protection is off on the system volume",
            severity="high",
        )


@rule(
    rule_id="TELEMETRY_GAP",
    title="Collection could not read part of the host",
    severity="info",
    category="operations",
    remediation=(
        "Run the collector with administrative rights, confirm WMI/CIM health, and "
        "close the gap so the host is fully assessed."
    ),
    description=(
        "Missing data is an operational risk of its own: an unassessed host looks "
        "clean in reports."
    ),
)
def check_telemetry_gap(inventory: HostInventory, config: Dict[str, Any]) -> Iterable[Hit]:
    for error in inventory.collection_errors:
        yield Hit(subject="collection", detail=error, severity="info")


def rules_summary() -> List[Dict[str, str]]:
    """Rule metadata for documentation and the ``rules`` subcommand."""
    return [
        {
            "rule_id": current.rule_id,
            "title": current.title,
            "severity": current.severity,
            "category": current.category,
            "description": current.description,
        }
        for current in RULES
    ]
