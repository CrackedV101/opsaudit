"""opsaudit — dependency-free endpoint compliance auditing and reporting."""

from .models import AuditResult, Finding, HostInventory
from .rules import RULES, run_rules, rules_summary

__version__ = "1.0.0"

__all__ = [
    "AuditResult",
    "Finding",
    "HostInventory",
    "RULES",
    "run_rules",
    "rules_summary",
    "__version__",
]
