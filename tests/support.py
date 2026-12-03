"""Shared fixtures for the test suite."""

from opsaudit.models import Disk, HostInventory, LocalUser, Service


def clean_inventory(**overrides):
    """A host that passes every control in the default baseline."""
    values = {
        "hostname": "WKS-0142",
        "os_family": "windows",
        "os_name": "Microsoft Windows 11 Pro",
        "os_version": "10.0.22631",
        "os_build": "22631",
        "uptime_hours": 24.0,
        "pending_reboot": False,
        "disks": [Disk(mount="C:", total_gb=476.0, free_gb=210.0)],
        "services": [
            Service(name="WinDefend", state="Running", start_mode="Automatic"),
            Service(name="wuauserv", state="Running", start_mode="Manual"),
            Service(name="EventLog", state="Running", start_mode="Automatic"),
            Service(name="LanmanServer", state="Running", start_mode="Automatic"),
        ],
        "local_admins": ["Administrator", "helpdesk-support"],
        "local_users": [
            LocalUser(name="Administrator", enabled=True, password_never_expires=False)
        ],
        "smb1_enabled": False,
        "firewall_enabled": True,
        "defender_enabled": True,
        "defender_signature_age_days": 1,
        "bitlocker_enabled": True,
        "guest_account_enabled": False,
        "collection_errors": [],
    }
    values.update(overrides)
    return HostInventory(**values)


WINDOWS_OUTPUT = """HOSTNAME=WKS-0142
OSFamily=windows
OSName=Microsoft Windows 11 Pro
OSVersion=10.0.22631
OSBuild=22631
Boot=2024-05-01T08:15:00.0000000Z

Mount=C:
TotalGB=476.0
FreeGB=12.4

Name=WinDefend
DisplayName=Microsoft Defender Antivirus Service
State=Running
StartMode=Automatic

Name=wuauserv
DisplayName=Windows Update
State=Stopped
StartMode=Disabled

User=Administrator
Enabled=True
PasswordNeverExpires=True
LastLogon=

User=Guest
Enabled=False
PasswordNeverExpires=False
LastLogon=

Member=WKS-0142\\Administrator
Member=CONTOSO\\Domain Admins
Member=WKS-0142\\helpdesk-support

Profile=Domain
Enabled=True

Profile=Private
Enabled=False

RealTimeProtectionEnabled=False
AntivirusSignatureAge=11
SMB1=True

Volume=C:
ProtectionStatus=0

PendingReboot=1
"""
