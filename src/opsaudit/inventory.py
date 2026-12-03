"""Host collection.

Collectors shell out to the platform's own tooling and hand the raw output to a
pure ``parse_*`` function. Keeping parsing separate from execution means the
awkward parts (locale, column widths, partial failures) are unit tested against
captured fixture output instead of against a live machine.
"""

from __future__ import annotations

import getpass
import os
import platform
import re
import shutil
import socket
import subprocess
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .models import Disk, HostInventory, LocalUser, Service, utc_now

Runner = Callable[[Sequence[str], int], Tuple[int, str]]


class CollectorError(RuntimeError):
    """Raised when the platform collector cannot run at all."""


def default_runner(command: Sequence[str], timeout: int = 60) -> Tuple[int, str]:
    """Run a command and return (exit code, combined output)."""
    try:
        completed = subprocess.run(
            list(command),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        return 127, ""
    except subprocess.TimeoutExpired:
        return 124, ""
    output = (completed.stdout or "") + (completed.stderr or "")
    return completed.returncode, output


def powershell_command(script: str) -> List[str]:
    """Wrap a script so it runs under Windows PowerShell or PowerShell 7."""
    executable = shutil.which("powershell") or shutil.which("pwsh") or "powershell"
    return [executable, "-NoProfile", "-NonInteractive", "-Command", script]


# --------------------------------------------------------------------------- #
# Parsers (pure functions, unit tested against captured output)
# --------------------------------------------------------------------------- #


def parse_simple_records(text: str) -> List[Dict[str, str]]:
    """Parse ``Key=Value`` blocks separated by blank lines.

    Collector scripts dump one record per line as ``Name=Value`` and a blank
    line ends the record. This keeps parsing independent of PowerShell's table
    formatting, which changes with console width and locale.
    """
    records: List[Dict[str, str]] = []
    current: Dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            if current:
                records.append(current)
                current = {}
            continue
        if line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        current[key.strip()] = value.strip()
    if current:
        records.append(current)
    return records


def to_bool(value: Any) -> Optional[bool]:
    """Convert the many truthy spellings used by OS tooling."""
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in ("true", "1", "yes", "enabled", "on", "running"):
        return True
    if text in ("false", "0", "no", "disabled", "off", "stopped", ""):
        return False
    return None


def to_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(str(value).replace(",", "").strip())
    except (TypeError, ValueError):
        return default


def parse_services(text: str) -> List[Service]:
    """Parse service records with ``Name``, ``State`` and ``StartMode``."""
    services: List[Service] = []
    for record in parse_simple_records(text):
        name = record.get("Name") or ""
        if not name:
            continue
        services.append(
            Service(
                name=name,
                state=record.get("State") or "unknown",
                start_mode=record.get("StartMode") or "unknown",
                display_name=record.get("DisplayName") or "",
            )
        )
    return services


def parse_disks(text: str) -> List[Disk]:
    """Parse volume records with ``Mount``, ``TotalGB`` and ``FreeGB``."""
    disks: List[Disk] = []
    for record in parse_simple_records(text):
        mount = record.get("Mount") or record.get("DriveLetter") or ""
        if not mount:
            continue
        disks.append(
            Disk(
                mount=mount,
                total_gb=to_float(record.get("TotalGB")),
                free_gb=to_float(record.get("FreeGB")),
            )
        )
    return disks


def parse_local_users(text: str) -> List[LocalUser]:
    """Parse local account records."""
    users: List[LocalUser] = []
    for record in parse_simple_records(text):
        name = record.get("Name") or record.get("UserName") or ""
        if not name:
            continue
        users.append(
            LocalUser(
                name=name,
                enabled=to_bool(record.get("Enabled")),
                password_never_expires=to_bool(record.get("PasswordNeverExpires")),
                last_logon=record.get("LastLogon") or "",
            )
        )
    return users


def parse_admins(text: str) -> List[str]:
    """Parse the local Administrators group membership report.

    Membership lines are emitted back to back with no blank separator, so they
    cannot go through :func:`parse_simple_records` (which keys a record by name
    and would keep only the last member). Scan the raw lines instead.
    """
    admins: List[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("Member="):
            name = line[len("Member="):].strip()
            if name:
                admins.append(name)
    return admins


def parse_firewall(text: str) -> Optional[bool]:
    """Return True only when every firewall profile reports as enabled."""
    states = []
    for record in parse_simple_records(text):
        # Only firewall profile records carry both keys; user records also have
        # an "Enabled" value and must not leak into the firewall verdict.
        if "Profile" in record and "Enabled" in record:
            states.append(to_bool(record["Enabled"]))
    known = [state for state in states if state is not None]
    if not known:
        return None
    return all(known)


def parse_bitlocker(text: str) -> Optional[bool]:
    """Return True when the system volume reports full protection."""
    for record in parse_simple_records(text):
        value = (record.get("ProtectionStatus") or record.get("Status") or "").strip().lower()
        if not value:
            continue
        if "fully" in value or value in ("on", "1", "true"):
            return True
        return False
    return None


def parse_pending_reboot(text: str) -> Optional[bool]:
    """Any non-zero reboot flag means the host is waiting on a restart."""
    matches = re.findall(r"PendingReboot\s*=\s*(\d+)", text)
    if not matches:
        return None
    return any(int(value) != 0 for value in matches)


# --------------------------------------------------------------------------- #
# Collector scripts
# --------------------------------------------------------------------------- #

WINDOWS_SCRIPT = """
$ErrorActionPreference = 'SilentlyContinue'
'HOSTNAME=' + $env:COMPUTERNAME
'OSFamily=windows'
$os = Get-CimInstance Win32_OperatingSystem
'OSName=' + $os.Caption
'OSVersion=' + $os.Version
'OSBuild=' + $os.BuildNumber
'Boot=' + $os.LastBootUpTime.ToString('o')
''
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
  'Mount=' + $_.DeviceID
  'TotalGB=' + [math]::Round($_.Size / 1GB, 2)
  'FreeGB=' + [math]::Round($_.FreeSpace / 1GB, 2)
  ''
}
Get-Service | ForEach-Object {
  'Name=' + $_.Name
  'DisplayName=' + $_.DisplayName
  'State=' + $_.Status
  'StartMode=' + $_.StartType
  ''
}
Get-LocalUser | ForEach-Object {
  'User=' + $_.Name
  'Enabled=' + $_.Enabled
  'PasswordNeverExpires=' + $_.PasswordNeverExpires
  'LastLogon=' + $_.LastLogon
  ''
}
Get-LocalGroupMember -Group 'Administrators' | ForEach-Object {
  'Member=' + $_.Name
  ''
}
Get-NetFirewallProfile | ForEach-Object {
  'Profile=' + $_.Name
  'Enabled=' + $_.Enabled
  ''
}
Get-MpComputerStatus | ForEach-Object {
  'RealTimeProtectionEnabled=' + $_.RealTimeProtectionEnabled
  'AntivirusSignatureAge=' + $_.AntivirusSignatureAge
  'SMB1=' + (Get-SmbServerConfiguration).EnableSMB1Protocol
  ''
}
Get-CimInstance -Namespace 'root/cimv2/security/microsoftvolumeencryption' -ClassName 'Win32_EncryptableVolume' |
  ForEach-Object {
  'Volume=' + $_.DriveLetter
  'ProtectionStatus=' + $_.ProtectionStatus
  ''
}
$pending = @(
  (Test-Path 'HKLM:/SOFTWARE/Microsoft/Windows/CurrentVersion/Component Based Servicing/RebootPending'),
  (Test-Path 'HKLM:/SOFTWARE/Microsoft/Windows/CurrentVersion/WindowsUpdate/Auto Update/RebootRequired')
)
'PendingReboot=' + (@($pending | Where-Object { $_ }).Count)
"""

LINUX_SCRIPT = """
echo "HOSTNAME=$(hostname)"
echo "OSFamily=linux"
echo "OSName=$(uname -s)"
echo "OSVersion=$(uname -r)"
echo "OSBuild=$(uname -v)"
echo "Boot=$(uptime -s 2>/dev/null)"
echo
df -P -B1 -x tmpfs -x devtmpfs 2>/dev/null | tail -n +2 | while read -r fs blocks used avail pct mount; do
  echo "Mount=$mount"
  echo "TotalGB=$(awk -v b="$blocks" 'BEGIN { printf "%.2f", b/1073741824 }')"
  echo "FreeGB=$(awk -v b="$avail" 'BEGIN { printf "%.2f", b/1073741824 }')"
  echo
done
systemctl list-units --type=service --all --no-legend --plain 2>/dev/null | while read -r unit load active rest; do
  echo "Name=${unit%.service}"
  echo "State=$active"
  echo "StartMode=$load"
  echo
done
getent passwd | awk -F: '$3 >= 1000 || $1 == "root" { print "User="$1; print "Enabled=True"; print "" }'
echo "PendingReboot=0"
"""


# --------------------------------------------------------------------------- #
# Collection
# --------------------------------------------------------------------------- #


def _uptime_hours_from_boot(boot_value: str) -> float:
    """Hours since boot, given an ISO-8601 or ``uptime -s`` style timestamp."""
    text = (boot_value or "").strip()
    if not text:
        return 0.0
    parsed = None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if parsed is None:
        return 0.0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    delta = datetime.now(timezone.utc) - parsed
    return max(delta.total_seconds() / 3600.0, 0.0)


def parse_windows_collection(text: str, hostname: str = "") -> HostInventory:
    """Turn the Windows collector output into a HostInventory."""
    records = parse_simple_records(text)
    scalars: Dict[str, str] = {}
    for record in records:
        for key, value in record.items():
            scalars.setdefault(key, value)

    users = []
    for record in records:
        name = record.get("User")
        if not name:
            continue
        users.append(
            LocalUser(
                name=name,
                enabled=to_bool(record.get("Enabled")),
                password_never_expires=to_bool(record.get("PasswordNeverExpires")),
                last_logon=record.get("LastLogon") or "",
            )
        )

    # Group membership lines are not blank-line separated, so they must be read
    # from the raw output rather than from the record blocks.
    admins = sorted(set(parse_admins(text)))

    disks = parse_disks(text)
    services = parse_services(text)
    errors: List[str] = []
    if not disks:
        errors.append("no fixed volumes reported")
    if not services:
        errors.append("service enumeration returned nothing")

    guest_enabled: Optional[bool] = None
    for user in users:
        if user.name.strip().lower() == "guest" and user.enabled is not None:
            guest_enabled = user.enabled

    signature_age = scalars.get("AntivirusSignatureAge")
    return HostInventory(
        hostname=scalars.get("HOSTNAME") or hostname or socket.gethostname(),
        os_family="windows",
        os_name=scalars.get("OSName") or "",
        os_version=scalars.get("OSVersion") or "",
        os_build=scalars.get("OSBuild") or "",
        uptime_hours=_uptime_hours_from_boot(scalars.get("Boot") or ""),
        pending_reboot=parse_pending_reboot(text),
        disks=disks,
        services=services,
        local_admins=admins,
        local_users=users,
        smb1_enabled=to_bool(scalars.get("SMB1")),
        firewall_enabled=parse_firewall(text),
        defender_enabled=to_bool(scalars.get("RealTimeProtectionEnabled")),
        defender_signature_age_days=(
            int(to_float(signature_age)) if signature_age not in (None, "") else None
        ),
        bitlocker_enabled=parse_bitlocker(text),
        guest_account_enabled=guest_enabled,
        collected_at=utc_now(),
        collected_by=getpass.getuser(),
        collection_errors=errors,
    )


def parse_linux_collection(text: str, hostname: str = "") -> HostInventory:
    """Turn the Linux collector output into a HostInventory."""
    records = parse_simple_records(text)
    scalars: Dict[str, str] = {}
    for record in records:
        for key, value in record.items():
            scalars.setdefault(key, value)

    users = []
    for record in records:
        name = record.get("User")
        if name:
            users.append(LocalUser(name=name, enabled=to_bool(record.get("Enabled"))))

    disks = parse_disks(text)
    errors: List[str] = []
    if not disks:
        errors.append("df returned no usable volumes")

    return HostInventory(
        hostname=scalars.get("HOSTNAME") or hostname or socket.gethostname(),
        os_family="linux",
        os_name=scalars.get("OSName") or "",
        os_version=scalars.get("OSVersion") or "",
        os_build=scalars.get("OSBuild") or "",
        uptime_hours=_uptime_hours_from_boot(scalars.get("Boot") or ""),
        pending_reboot=to_bool(scalars.get("PendingReboot")),
        disks=disks,
        services=parse_services(text),
        local_users=users,
        collected_at=utc_now(),
        collected_by=getpass.getuser(),
        collection_errors=errors,
    )


def collect_portable() -> HostInventory:
    """Minimal, dependency free collection that works on any platform."""
    disks: List[Disk] = []
    for candidate in ("/", "C:/"):
        try:
            usage = shutil.disk_usage(candidate)
        except OSError:
            continue
        disks.append(
            Disk(
                mount=candidate,
                total_gb=round(usage.total / (1024 ** 3), 2),
                free_gb=round(usage.free / (1024 ** 3), 2),
            )
        )
    return HostInventory(
        hostname=socket.gethostname(),
        os_family=platform.system().lower() or "unknown",
        os_name=platform.system(),
        os_version=platform.release(),
        os_build=platform.version(),
        disks=disks,
        collected_at=utc_now(),
        collected_by=getpass.getuser() or os.environ.get("USERNAME", ""),
        collection_errors=[] if disks else ["no volumes could be measured"],
    )


def collect(runner: Optional[Runner] = None, timeout: int = 90) -> HostInventory:
    """Collect inventory for the local host on the current platform."""
    runner = runner or default_runner
    family = platform.system().lower()
    if family.startswith("win"):
        code, output = runner(powershell_command(WINDOWS_SCRIPT), timeout)
        if code != 0 and not output.strip():
            raise CollectorError(f"PowerShell collection failed with exit code {code}")
        return parse_windows_collection(output)
    if family == "linux":
        code, output = runner(["sh", "-c", LINUX_SCRIPT], timeout)
        if code != 0 and not output.strip():
            raise CollectorError(f"shell collection failed with exit code {code}")
        return parse_linux_collection(output)
    # macOS and anything else: fall back to portable introspection.
    return collect_portable()
