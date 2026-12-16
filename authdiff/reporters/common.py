"""Helpers shared by the machine-readable reporters."""
import re

from authdiff.models import Finding

_BEARER = re.compile(r"(Authorization:\s*Bearer\s+)[^\s'\"\\]+", re.IGNORECASE)


def redact(command: str, role: str) -> str:
    """Swap a real bearer token for a placeholder.

    Report files get uploaded as CI artifacts and to GitHub, so they must
    never carry credentials.
    """
    return _BEARER.sub(lambda m: f"{m.group(1)}<{role.upper()}_TOKEN>", command)


def repro_steps(finding: Finding) -> list[str]:
    """Setup requests (sent as the victim), then the exploit (as the attacker)."""
    setup_role = finding.victim_role or finding.attacker_role
    return [
        *(redact(curl, setup_role) for curl in finding.setup_curls),
        redact(finding.repro_curl, finding.attacker_role),
    ]


def worst_first(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: f.severity.rank, reverse=True)
