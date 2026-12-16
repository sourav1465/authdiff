"""Make --allow-writes findings reproducible after cleanup.

Cleanup deletes the object the exploit curl points at. So each finding gets
the POST that creates a fresh one, and the dead ID becomes <ID>.
"""
import json
import re

from authdiff.graph import find_edges, generate_payload
from authdiff.models import Endpoint, Finding, RoleConfig


def _quote(text: str) -> str:
    # Double quotes work in bash and cmd. Paths and field names come from the
    # target's spec, so $ and backticks are escaped: otherwise a hostile spec
    # could run commands on the developer's machine when the curl is pasted.
    for char in ('\\', '"', '$', '`'):
        text = text.replace(char, "\\" + char)
    return f'"{text}"'


def _create_curl(producer: Endpoint, owner: RoleConfig, base_url: str) -> str:
    # Same payload the scanner itself used when it created the object.
    body = json.dumps(generate_payload(producer.body_fields, label=owner.name))
    return " ".join([
        "curl", "-i", "-X", producer.method,
        "-H", f'"Authorization: Bearer {owner.token}"',
        "-H", '"Content-Type: application/json"',
        "-d", _quote(body),
        _quote(base_url.rstrip("/") + producer.path),
    ])


def _hide_id(command: str, endpoint: Endpoint, base_url: str) -> str:
    """Replace the deleted object's ID in the exploit URL with <ID>."""
    before, after = re.split(r"\{\w+\}", endpoint.path, maxsplit=1)
    prefix = base_url.rstrip("/") + before
    pattern = re.escape(prefix) + r"[^/\s\"'?]+" + re.escape(after)
    return re.sub(pattern, lambda _: f"{prefix}<ID>{after}", command)


def attach_setup_steps(
    findings: list[Finding],
    endpoints: list[Endpoint],
    roles: list[RoleConfig],
    base_url: str,
    privileged_roles: frozenset[str],
) -> None:
    """Fill finding.setup_curls (in place) for findings on created objects."""
    producers = {
        (e.consumer.method, e.consumer.path): e.producer
        for e in find_edges(endpoints)
    }
    owners = {
        r.name: r for r in roles
        if r.token is not None and r.name not in privileged_roles
    }

    for finding in findings:
        endpoint = finding.endpoint
        producer = producers.get((endpoint.method, endpoint.path))
        if producer is None:
            continue  # no created object involved, e.g. GET /admin/users

        # BOLA names a victim. Otherwise any ordinary user but the attacker.
        owner = owners.get(finding.victim_role or "") or next(
            (r for name, r in owners.items() if name != finding.attacker_role),
            None,
        )
        if owner is None:
            continue

        finding.setup_curls = [_create_curl(producer, owner, base_url)]
        finding.repro_curl = _hide_id(finding.repro_curl, endpoint, base_url)
