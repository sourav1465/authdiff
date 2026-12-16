"""Machine-readable JSON report."""
import json

from authdiff.models import Finding, Severity
from authdiff.reporters.common import repro_steps, worst_first


def render_json(findings: list[Finding]) -> str:
    report = {
        "tool": "authdiff",
        "format_version": 1,
        "summary": {
            "total": len(findings),
            **{s.value: sum(f.severity == s for f in findings) for s in Severity},
        },
        "findings": [
            {
                "type": f.type.value,
                "severity": f.severity.value,
                "method": f.endpoint.method,
                "path": f.endpoint.path,
                "operation_id": f.endpoint.operation_id,
                "attacker_role": f.attacker_role,
                "victim_role": f.victim_role,
                "evidence": f.evidence,
                "repro_steps": repro_steps(f),
            }
            for f in worst_first(findings)
        ],
    }
    return json.dumps(report, indent=2)
