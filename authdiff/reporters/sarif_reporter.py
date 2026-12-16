"""SARIF 2.1.0 report for GitHub Code Scanning."""
import hashlib
import json

from authdiff.models import Finding, FindingType, Severity
from authdiff.reporters.common import repro_steps, worst_first

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}
RULES = {
    FindingType.BOLA: (
        "BrokenObjectLevelAuthorization",
        "A user can reach another user's object (OWASP API1).",
    ),
    FindingType.BFLA: (
        "BrokenFunctionLevelAuthorization",
        "A role can call a function it should not (OWASP API5).",
    ),
}


def _rule_id(kind: FindingType) -> str:
    return f"authdiff/{kind.value.lower()}"


def _fingerprint(f: Finding) -> str:
    # Built from the path TEMPLATE and roles only: object IDs change on every
    # scan and would make GitHub open a new alert each time.
    key = "|".join([
        f.type.value, f.endpoint.method, f.endpoint.path,
        f.attacker_role, f.victim_role or "",
    ])
    return hashlib.sha256(key.encode()).hexdigest()


def _result(f: Finding, spec_uri: str) -> dict:
    endpoint = f"{f.endpoint.method} {f.endpoint.path}"
    steps = "\n".join(repro_steps(f))
    digest = _fingerprint(f)
    return {
        "ruleId": _rule_id(f.type),
        "level": LEVELS[f.severity],
        "message": {
            "text": f"{endpoint} (attacker: {f.attacker_role}): {f.evidence}\n\n"
                    f"Reproduce:\n{steps}"
        },
        # GitHub needs a file location. An API finding has no source line,
        # so it points at the spec.
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": spec_uri},
                "region": {"startLine": 1},
            },
            "logicalLocations": [{"fullyQualifiedName": endpoint}],
        }],
        # primaryLocationLineHash is the key GitHub uses to match alerts.
        "partialFingerprints": {
            "primaryLocationLineHash": f"{digest}:1",
            "authdiff/v1": digest,
        },
        "properties": {"severity": f.severity.value},
    }


def render_sarif(findings: list[Finding], spec_uri: str = "openapi.json") -> str:
    rules = [
        {
            "id": _rule_id(kind),
            "name": name,
            "shortDescription": {"text": text},
            "fullDescription": {"text": text},
            "help": {"text": text},
        }
        for kind, (name, text) in RULES.items()
    ]
    log = {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "AuthDiff", "version": "1.0.0", "rules": rules}},
            "results": [_result(f, spec_uri) for f in worst_first(findings)],
        }],
    }
    return json.dumps(log, indent=2)
