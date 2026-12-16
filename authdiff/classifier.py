"""Decides which replay results are real authorization flaws.

BOLA: status code first ("did a non-owner get 2xx?"), then the response
bodies (differ.py) decide whether that 2xx actually exposed anything.
BFLA: status code plus the policy file.
"""
import json
import logging
from dataclasses import dataclass, field

from authdiff.differ import DiffResult, DiffVerdict, compare_responses, is_empty
from authdiff.models import (
    Endpoint,
    Finding,
    FindingType,
    PolicyRule,
    ReplayResult,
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


@dataclass
class Attempt:
    """One role's request and what came back.

    The plan is kept NEXT TO the result because, for writes, every role has
    its own object and therefore its own URL.
    """
    plan: RequestPlan
    result: ReplayResult


@dataclass
class AttemptGroup:
    """Everything needed to judge one (endpoint, owner) pair."""
    endpoint: Endpoint
    owner_role: str | None
    attempts: list[Attempt] = field(default_factory=list)


def _group_results(all_results: list[PlanResults]) -> list[AttemptGroup]:
    """Merge the one-role-per-plan results of state-changing requests.

    Only plans with `acting_role` are merged, by (method, path, owner).
    Read plans already hold every role. Merging them too would be wrong:
    two seed IDs with the same owner share that key, and one object's
    responses would overwrite the other's.
    """
    groups: list[AttemptGroup] = []
    merged: dict[tuple[str, str, str | None], AttemptGroup] = {}

    for entry in all_results:
        plan = entry.plan
        if plan.acting_role is None:
            group = AttemptGroup(plan.endpoint, plan.owner_role)
            groups.append(group)
        else:
            key = (plan.endpoint.method, plan.endpoint.path, plan.owner_role)
            if key not in merged:
                merged[key] = AttemptGroup(plan.endpoint, plan.owner_role)
                groups.append(merged[key])
            group = merged[key]
        group.attempts.extend(Attempt(plan, result) for result in entry.results)

    return groups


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
    if plan.body is not None:
        # A PUT without its body would not reproduce anything. Inner quotes
        # are escaped so the JSON survives inside the double quotes.
        escaped = json.dumps(plan.body).replace('"', '\\"')
        parts += ["-H", '"Content-Type: application/json"', "-d", f'"{escaped}"']
    parts.append(f'"{base_url.rstrip("/")}{plan.resolved_path}"')
    return " ".join(parts)


def _judge_bodies(
    method: str, owner: ReplayResult, attacker: ReplayResult
) -> tuple[Severity | None, DiffResult, str]:
    """Turn the two bodies into (severity or None, diff, reason).

    None means "no finding". MEDIUM means "a human should look".
    """
    diff = compare_responses(owner.body, attacker.body)

    # The replayer stores non-JSON responses (PDF, CSV, HTML) as None. A
    # 200 GET with no JSON on either side might be a leaked file, so we
    # must not silently call it safe. (204 really has no content.)
    if (method == "GET" and owner.body is None and attacker.body is None
            and attacker.status_code != 204):
        return Severity.MEDIUM, diff, "needs review: no JSON body to compare"

    # Writes: the owner got nothing back but the attacker got a body. The
    # differ treats null as matching any shape, so without this check an
    # error message in the attacker's body would be "confirmed".
    if method != "GET" and is_empty(owner.body) and not is_empty(attacker.body):
        return Severity.MEDIUM, diff, "needs review: only the attacker got a body"

    if diff.confirms_exposure(method):
        return Severity.HIGH, diff, f"confirmed, bodies: {diff.verdict.value}"

    if diff.verdict == DiffVerdict.SAME_SHAPE:  # only reachable for GET
        return Severity.MEDIUM, diff, "needs review: same fields, different values"

    return None, diff, f"no exposure, bodies: {diff.verdict.value}"


def _find_bola(
    group: AttemptGroup,
    roles_by_name: dict[str, RoleConfig],
    base_url: str,
    privileged_roles: frozenset[str],
) -> list[Finding]:
    """BOLA: a role that does not own the object still got it."""
    owner = group.owner_role
    endpoint = group.endpoint

    # No known owner -> nothing to compare against, so no BOLA verdict.
    # Public endpoints are open to everyone BY DESIGN, so a 200 for a
    # stranger there is correct behaviour, not a bug.
    if owner is None or not endpoint.requires_auth:
        return []

    by_role = {attempt.result.role: attempt for attempt in group.attempts}

    # Baseline: the owner must succeed on their own object. Otherwise the ID
    # or the generated body is probably wrong, and comparing is noise.
    baseline = by_role.get(owner)
    if baseline is None or not _is_success(baseline.result.status_code):
        logger.warning(
            "Skipping BOLA check for %s %s: owner '%s' did not get 2xx (got %s)",
            endpoint.method, endpoint.path, owner,
            baseline.result.status_code if baseline else "no result",
        )
        return []

    findings: list[Finding] = []
    for attempt in group.attempts:
        result = attempt.result
        if result.role == owner or result.role in privileged_roles:
            continue
        if not _is_success(result.status_code):
            continue  # correctly denied

        severity, diff, reason = _judge_bodies(
            endpoint.method, baseline.result, result
        )
        if severity is None:
            logger.info("%s %s as %s: %s",
                        endpoint.method, endpoint.path, result.role, reason)
            continue

        attacker = roles_by_name[result.role]
        # Guest = no login needed at all, so a CONFIRMED guest leak is worse.
        # An unconfirmed one stays MEDIUM whoever made it.
        if severity == Severity.HIGH and attacker.token is None:
            severity = Severity.CRITICAL

        findings.append(
            Finding(
                type=FindingType.BOLA,
                severity=severity,
                endpoint=endpoint,
                attacker_role=result.role,
                victim_role=owner,
                evidence=(
                    f"{result.role} got HTTP {result.status_code} on "
                    f"{attempt.plan.resolved_path}, an object owned by {owner} "
                    f"(owner baseline: HTTP {baseline.result.status_code}); "
                    f"{reason}."
                ),
                repro_curl=_build_curl(attempt.plan, attacker, base_url),
            )
        )
    return findings


def _find_matching_rule(endpoint: Endpoint, policy: list[PolicyRule]) -> PolicyRule | None:
    # We compare against the spec's path TEMPLATE ("/admin/users",
    # "/accounts/{account_id}"), not the resolved path, so one rule covers
    # every ID. Exact match only (no wildcards yet).
    for rule in policy:
        if rule.method == endpoint.method and rule.path_pattern == endpoint.path:
            return rule
    return None


def _find_bfla(
    group: AttemptGroup,
    policy: list[PolicyRule],
    roles_by_name: dict[str, RoleConfig],
    base_url: str,
) -> list[Finding]:
    """BFLA: a role outside the policy's allowed list got through."""
    rule = _find_matching_rule(group.endpoint, policy)
    if rule is None:
        return []  # no declared policy -> we can't say what is "wrong"

    findings: list[Finding] = []
    for attempt in group.attempts:
        result = attempt.result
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
                endpoint=group.endpoint,
                attacker_role=result.role,
                victim_role=None,  # a function has no "victim object"
                evidence=(
                    f"Policy allows only {rule.allowed_roles}, but {result.role} "
                    f"got HTTP {result.status_code} on {attempt.plan.resolved_path}."
                ),
                repro_curl=_build_curl(attempt.plan, attacker, base_url),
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

    for group in _group_results(all_results):
        findings.extend(
            _find_bola(group, roles_by_name, config.target_url, privileged_roles)
        )

        for finding in _find_bfla(group, config.policy, roles_by_name, config.target_url):
            # One group per owner/seed, so the same BFLA can show up several
            # times. It is a flaw of the endpoint, so report it once.
            key = (finding.endpoint.method, finding.endpoint.path, finding.attacker_role)
            if key in seen_bfla:
                continue
            seen_bfla.add(key)
            findings.append(finding)

    return findings
