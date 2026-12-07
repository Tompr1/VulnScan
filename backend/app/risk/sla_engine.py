"""
SLA engine — remediation guidance by severity.

The deadline of a finding follows its business priority, not its severity
alone (app.business_context.priority), so the text saved with a finding
names no number of days: the priority, and so the deadline, can change
when the client's business context does.
"""
from __future__ import annotations

from app.risk.severity import Severity

_GUIDANCE: dict[Severity, str] = {
    Severity.CRITICAL: (
        "Prioritize patching immediately. Apply vendor-provided fixes and consider "
        "temporary mitigations while permanent fixes are deployed."
    ),
    Severity.HIGH: (
        "Apply available patches promptly, review vendor advisories, and implement "
        "compensating controls if immediate patching is not feasible."
    ),
    Severity.MEDIUM: (
        "Plan patching during the next maintenance window. Review if compensating "
        "controls are already in place."
    ),
    Severity.LOW: (
        "Address during regular patching cycles. Document any accepted risk if "
        "remediation is deferred."
    ),
}


def sla_policy_text(severity: Severity) -> str | None:
    """Remediation policy paragraph for a finding, None for informational ones."""
    if severity is Severity.INFO:
        return None
    return (
        f"[SLA POLICY] This is a {severity.value.upper()} severity vulnerability. "
        f"Its remediation deadline follows its business priority (P1-P4). {_GUIDANCE[severity]}"
    )
