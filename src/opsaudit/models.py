"""Data structures shared by the collector, rule engine, store and reports.

The audit pipeline is deliberately dependency free: it has to run on locked
down management servers and freshly imaged endpoints with nothing but the
Python standard library available.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}

INVENTORY_SCHEMA_VERSION = 1


def utc_now() -> str:
    """Return the current time as an ISO-8601 UTC string."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def severity_rank(value: str) -> int:
    return SEVERITY_RANK.get(severity_rank_key(value), 0)


def severity_rank_key(value: str) -> str:
    """Normalise a severity label to one of SEVERITIES."""
    label = str(value).strip().lower()
    return label if label in SEVERITY_RANK else "info"


def severity_at_least(value: str, threshold: str) -> bool:
    """True when ``value`` is at least as severe as ``threshold``."""
    return severity_rank(value) >= severity_rank(threshold)


@dataclass
class Disk:
    """A mounted volume with total and free capacity in gigabytes."""

    mount: str
    total_gb: float
    free_gb: float

    @property
    def used_gb(self) -> float:
        return round(max(self.total_gb - self.free_gb, 0.0), 2)

    @property
    def free_pct(self) -> float:
        if self.total_gb <= 0:
            return 0.0
        return round(max(self.free_gb, 0.0) / self.total_gb * 100.0, 2)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mount": self.mount,
            "total_gb": round(self.total_gb, 2),
            "free_gb": round(self.free_gb, 2),
            "used_gb": self.used_gb,
            "free_pct": self.free_pct,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Disk":
        return cls(
            mount=str(data.get("mount") or ""),
            total_gb=float(data.get("total_gb") or 0.0),
            free_gb=float(data.get("free_gb") or 0.0),
        )


@dataclass
class Service:
    """A system service as reported by the host."""

    name: str
    state: str = "unknown"
    start_mode: str = "unknown"
    display_name: str = ""

    @property
    def is_running(self) -> bool:
        return self.state.strip().lower() in ("running", "active", "started")

    @property
    def is_disabled(self) -> bool:
        return self.start_mode.strip().lower() in ("disabled", "disable")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "state": self.state,
            "start_mode": self.start_mode,
            "display_name": self.display_name,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Service":
        return cls(
            name=str(data.get("name") or ""),
            state=str(data.get("state") or "unknown"),
            start_mode=str(data.get("start_mode") or "unknown"),
            display_name=str(data.get("display_name") or ""),
        )


@dataclass
class LocalUser:
    """A local account on the host."""

    name: str
    enabled: Optional[bool] = None
    password_never_expires: Optional[bool] = None
    last_logon: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "enabled": self.enabled,
            "password_never_expires": self.password_never_expires,
            "last_logon": self.last_logon,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "LocalUser":
        return cls(
            name=str(data.get("name") or ""),
            enabled=data.get("enabled"),
            password_never_expires=data.get("password_never_expires"),
            last_logon=str(data.get("last_logon") or ""),
        )


@dataclass
class HostInventory:
    """Everything one collection run learned about a single host."""

    hostname: str
    os_family: str = "unknown"
    os_name: str = ""
    os_version: str = ""
    os_build: str = ""
    uptime_hours: float = 0.0
    pending_reboot: Optional[bool] = None
    disks: List[Disk] = field(default_factory=list)
    services: List[Service] = field(default_factory=list)
    local_admins: List[str] = field(default_factory=list)
    local_users: List[LocalUser] = field(default_factory=list)
    smb1_enabled: Optional[bool] = None
    firewall_enabled: Optional[bool] = None
    defender_enabled: Optional[bool] = None
    defender_signature_age_days: Optional[int] = None
    bitlocker_enabled: Optional[bool] = None
    guest_account_enabled: Optional[bool] = None
    collected_at: str = field(default_factory=utc_now)
    collected_by: str = ""
    collection_errors: List[str] = field(default_factory=list)

    def find_service(self, name: str) -> Optional[Service]:
        wanted = str(name).strip().lower()
        for service in self.services:
            if service.name.strip().lower() == wanted:
                return service
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": INVENTORY_SCHEMA_VERSION,
            "hostname": self.hostname,
            "os_family": self.os_family,
            "os_name": self.os_name,
            "os_version": self.os_version,
            "os_build": self.os_build,
            "uptime_hours": round(self.uptime_hours, 2),
            "pending_reboot": self.pending_reboot,
            "disks": [disk.to_dict() for disk in self.disks],
            "services": [service.to_dict() for service in self.services],
            "local_admins": list(self.local_admins),
            "local_users": [user.to_dict() for user in self.local_users],
            "smb1_enabled": self.smb1_enabled,
            "firewall_enabled": self.firewall_enabled,
            "defender_enabled": self.defender_enabled,
            "defender_signature_age_days": self.defender_signature_age_days,
            "bitlocker_enabled": self.bitlocker_enabled,
            "guest_account_enabled": self.guest_account_enabled,
            "collected_at": self.collected_at,
            "collected_by": self.collected_by,
            "collection_errors": list(self.collection_errors),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "HostInventory":
        return cls(
            hostname=str(data.get("hostname") or "unknown"),
            os_family=str(data.get("os_family") or "unknown"),
            os_name=str(data.get("os_name") or ""),
            os_version=str(data.get("os_version") or ""),
            os_build=str(data.get("os_build") or ""),
            uptime_hours=float(data.get("uptime_hours") or 0.0),
            pending_reboot=data.get("pending_reboot"),
            disks=[Disk.from_dict(item) for item in data.get("disks") or []],
            services=[Service.from_dict(item) for item in data.get("services") or []],
            local_admins=[str(item) for item in data.get("local_admins") or []],
            local_users=[LocalUser.from_dict(item) for item in data.get("local_users") or []],
            smb1_enabled=data.get("smb1_enabled"),
            firewall_enabled=data.get("firewall_enabled"),
            defender_enabled=data.get("defender_enabled"),
            defender_signature_age_days=data.get("defender_signature_age_days"),
            bitlocker_enabled=data.get("bitlocker_enabled"),
            guest_account_enabled=data.get("guest_account_enabled"),
            collected_at=str(data.get("collected_at") or utc_now()),
            collected_by=str(data.get("collected_by") or ""),
            collection_errors=[str(item) for item in data.get("collection_errors") or []],
        )


@dataclass
class Finding:
    """One failed check against one host."""

    rule_id: str
    severity: str
    title: str
    host: str
    subject: str = ""
    detail: str = ""
    remediation: str = ""
    category: str = "general"

    @property
    def fingerprint(self) -> str:
        """Stable identifier used to track a finding across scans."""
        raw = "|".join((self.host.lower(), self.rule_id, self.subject.lower()))
        return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "host": self.host,
            "subject": self.subject,
            "detail": self.detail,
            "remediation": self.remediation,
            "category": self.category,
            "fingerprint": self.fingerprint,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        return cls(
            rule_id=str(data.get("rule_id") or ""),
            severity=severity_rank_key(data.get("severity") or "info"),
            title=str(data.get("title") or ""),
            host=str(data.get("host") or ""),
            subject=str(data.get("subject") or ""),
            detail=str(data.get("detail") or ""),
            remediation=str(data.get("remediation") or ""),
            category=str(data.get("category") or "general"),
        )


@dataclass
class AuditResult:
    """The inventory of one host plus every finding raised against it."""

    inventory: HostInventory
    findings: List[Finding] = field(default_factory=list)
    tool_version: str = ""
    generated_at: str = field(default_factory=utc_now)

    @property
    def host(self) -> str:
        return self.inventory.hostname

    def counts(self) -> Dict[str, int]:
        counts = {severity: 0 for severity in SEVERITIES}
        for finding in self.findings:
            key = severity_rank_key(finding.severity)
            counts[key] = counts.get(key, 0) + 1
        return counts

    @property
    def worst_severity(self) -> str:
        if not self.findings:
            return "none"
        return max((severity_rank_key(finding.severity) for finding in self.findings), key=severity_rank)

    def has_at_least(self, threshold: str) -> bool:
        return any(severity_at_least(finding.severity, threshold) for finding in self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool_version": self.tool_version,
            "generated_at": self.generated_at,
            "host": self.host,
            "counts": self.counts(),
            "worst_severity": self.worst_severity,
            "inventory": self.inventory.to_dict(),
            "findings": [finding.to_dict() for finding in self.findings],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuditResult":
        raw_inventory = data.get("inventory") or {"hostname": data.get("host", "unknown")}
        return cls(
            inventory=HostInventory.from_dict(raw_inventory),
            findings=[Finding.from_dict(item) for item in data.get("findings") or []],
            tool_version=str(data.get("tool_version") or ""),
            generated_at=str(data.get("generated_at") or utc_now()),
        )


def dumps(payload: Any, indent: int = 2) -> str:
    """Serialise a payload to indented JSON with stable key order."""
    return json.dumps(payload, indent=indent, sort_keys=True, default=str) + "\n"
