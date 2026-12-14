"""Decides which replay results are real authorization flaws.

v0.1 uses status codes only: "2xx for someone who should be denied".
v0.2 adds response-body diffing to cut false positives further.
"""
import logging

from authdiff.models import (
    Endpoint,
    Finding,
    FindingType,
    PolicyRule,
    RequestPlan,
    RoleConfig,
    Severity,
)
from authdiff.replayer import PlanResults
from authdiff.roles import AuthDiffConfig

logger = logging.getLogger(__name__)

# Roles that are allowed to access ANY user's objects (admins). Without
# this, an admin reading Alice's account would be flagged as BOLA.
DEFAULT_PRIVILEGED_ROLES = frozenset({"admin"})


def _is_success(status_code: int) -> bool:
    # Only 2xx means "the server gave this role the thing". 401/403/404
    # are denials; 3xx is a redirect (usually to login); 0 is a network
    # error; we never count those as access.
    return 200 <= status_code < 300


def _build_curl(plan: RequestPlan, role: RoleConfig, base_url: str) -> str:
    # Double quotes (not single) so the command also works in Windows
    # cmd. In PowerShell type `curl.exe`, since `curl` is an alias there.
    parts = ["curl", "-i", "-X", plan.endpoint.method]
    if role.token is not None:
        parts += ["-H", f'"Authorization: Bearer {role.token}"']
    parts.append(f'"{base_url.rstrip("/")}{plan.resolved_path}"')
    return " ".join(parts)


def _find_bola(
    entry: PlanResults,
    roles_by_name: dict[str, RoleConfig],
    base_url: str,
    privileged_roles: frozenset[str],
) -> list[Finding]:
    """BOLA: a role that does not own the object still got it."""
    plan = entry.plan
    owner = plan.owner_role

    # No known owner -> nothing to compare against, so no BOLA verdict.
    # Public endpoints are open to everyone BY DESIGN, so a 200 for a
    # stranger there is correct behaviour, not a bug.
    if owner is None or not plan.endpoint.requires_auth:
        return []

    results_by_role = {result.role: result for result in entry.results}

    # Baseline: the owner must be able to read their own object. If not,
    # the seed ID is probably wrong/deleted, and judging other roles
    # against a broken baseline would produce noise.
    owner_result = results_by_role.get(owner)
    if owner_result is None or not _is_success(owner_result.status_code):
        logger.warning(
            "Skipping BOLA check for %s: owner '%s' did not get 2xx (got %s)",
            plan.resolved_path, owner,
            owner_result.status_code if owner_result else "no result",
        )
        return []

    findings: list[Finding] = []
    for result in entry.results:
        if result.role == owner or result.role in privileged_roles:
            continue
        if not _is_success(result.status_code):
            continue  # correctly denied

        attacker = roles_by_name[result.role]
        # A guest has no token at all, so reading someone's object needs
        # no login whatsoever: worse than one user snooping on another.
        severity = Severity.CRITICAL if attacker.token is None else Severity.HIGH

        findings.append(
            Finding(
                type=FindingType.BOLA,
                severity=severity,
                endpoint=plan.endpoint,
                attacker_role=result.role,
                victim_role=owner,
                evidence=(
                    f"{result.role} got HTTP {result.status_code} on "
                    f"{plan.resolved_path}, an object owned by {owner} "
                    f"(owner's own request: HTTP {owner_result.status_code})."
                ),
                repro_curl=_build_curl(plan, attacker, base_url),
            )
        )
    return findings


def _find_matching_rule(endpoint: Endpoint, policy: list[PolicyRule]) -> PolicyRule | None:
    # We compare against the spec's path TEMPLATE ("/admin/users",
    # "/accounts/{account_id}"), not the resolved path, so one rule covers
    # every ID. Exact match only in v0.1 (no wildcards yet).
    for rule in policy:
        if rule.method == endpoint.method and rule.path_pattern == endpoint.path:
            return rule
    return None


def _find_bfla(
    entry: PlanResults,
    policy: list[PolicyRule],
    roles_by_name: dict[str, RoleConfig],
    base_url: str,
) -> list[Finding]:
    """BFLA: a role outside the policy's allowed list got through."""
    plan = entry.plan
    rule = _find_matching_rule(plan.endpoint, policy)
    if rule is None:
        return []  # no declared policy -> we can't say what is "wrong"

    findings: list[Finding] = []
    for result in entry.results:
        if result.role in rule.allowed_roles:
            continue
        if not _is_success(result.status_code):
            continue  # correctly denied

        attacker = roles_by_name[result.role]
        severity = Severity.CRITICAL if attacker.token is None else Severity.HIGH

        findings.append(
            Finding(
                type=FindingType.BFLA,
                severity=severity,
                endpoint=plan.endpoint,
                attacker_role=result.role,
                victim_role=None,  # a function has no "victim object"
                evidence=(
                    f"Policy allows only {rule.allowed_roles}, but {result.role} "
                    f"got HTTP {result.status_code} on {plan.resolved_path}."
                ),
                repro_curl=_build_curl(plan, attacker, base_url),
            )
        )
    return findings


def classify_all(
    all_results: list[PlanResults],
    config: AuthDiffConfig,
    privileged_roles: frozenset[str] = DEFAULT_PRIVILEGED_ROLES,
) -> list[Finding]:
    roles_by_name = {role.name: role for role in config.roles}

    findings: list[Finding] = []
    seen_bfla: set[tuple[str, str, str]] = set()

    for entry in all_results:
        findings.extend(
            _find_bola(entry, roles_by_name, config.target_url, privileged_roles)
        )

        for finding in _find_bfla(entry, config.policy, roles_by_name, config.target_url):
            # An endpoint with path params has one plan per seed ID, so the
            # same BFLA would be reported once per ID. A function-level flaw
            # is about the endpoint, not the ID, so report it once.
            key = (finding.endpoint.method, finding.endpoint.path, finding.attacker_role)
            if key in seen_bfla:
                continue
            seen_bfla.add(key)
            findings.append(finding)

    return findings
