"""Unit tests for the engine, plus end-to-end scans against VulnBank.

Run from the repo root:  python -m pytest
The end-to-end tests start their own VulnBank on a free port.
"""
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
import yaml

from authdiff.classifier import classify_all
from authdiff.differ import DiffVerdict, compare_responses
from authdiff.graph import find_edges
from authdiff.models import (
    BodyField, Endpoint, Finding, ReplayResult, RequestPlan, RoleConfig,
)
from authdiff.replayer import PlanResults
from authdiff.reporters.json_reporter import render_json
from authdiff.reporters.sarif_reporter import render_sarif
from authdiff.repro import attach_setup_steps
from authdiff.roles import AuthDiffConfig
from authdiff.spec_parser import ALL_METHODS, parse_endpoints

ROOT = Path(__file__).resolve().parents[1]
BASE = "http://api.test"
ROLES = [
    RoleConfig(name="admin", token="secret-admin"),
    RoleConfig(name="user_a", token="secret-a"),
    RoleConfig(name="user_b", token="secret-b"),
    RoleConfig(name="guest"),
]
CONFIG = AuthDiffConfig(target_url=BASE, roles=ROLES)
ITEM = Endpoint(method="GET", path="/accounts/{account_id}",
                path_params=["account_id"])


def entry(statuses_and_bodies, endpoint=ITEM, path="/accounts/1"):
    plan = RequestPlan(endpoint=endpoint, resolved_path=path, owner_role="user_a")
    results = [
        ReplayResult(role=role, status_code=status, body=body, elapsed_ms=1)
        for role, (status, body) in statuses_and_bodies.items()
    ]
    return PlanResults(plan=plan, results=results)


def leak_findings(path="/accounts/1"):
    data = {"id": 1, "balance": 10}
    return classify_all(
        [entry({"user_a": (200, data), "user_b": (200, data)}, path=path)], CONFIG
    )


# ------------------------------------------------------------ parser and graph

def test_parser_resolves_refs_and_hides_writes_by_default(tmp_path):
    spec = {
        "security": [{"bearer": []}],
        "paths": {
            "/accounts": {"post": {"requestBody": {"content": {"application/json": {
                "schema": {"$ref": "#/components/schemas/New"}}}}}},
            "/accounts/{account_id}": {
                "parameters": [{"name": "account_id", "in": "path"}],
                "get": {},
            },
            "/health": {"get": {"security": []}},
        },
        "components": {"schemas": {"New": {
            "properties": {"nickname": {"type": "string"}},
            "required": ["nickname"],
        }}},
    }
    file = tmp_path / "openapi.json"
    file.write_text(json.dumps(spec))

    assert {e.method for e in parse_endpoints(str(file))} == {"GET"}

    endpoints = parse_endpoints(str(file), ALL_METHODS)
    post = next(e for e in endpoints if e.method == "POST")
    assert [f.name for f in post.body_fields] == ["nickname"]
    assert not next(e for e in endpoints if e.path == "/health").requires_auth
    assert [(x.producer.path, x.consumer.path) for x in find_edges(endpoints)] == [
        ("/accounts", "/accounts/{account_id}")
    ]


# --------------------------------------------------------- differ / classifier

@pytest.mark.parametrize("attacker, verdict", [
    ({"id": 1, "balance": 10}, DiffVerdict.LEAK),
    ({"id": 2, "balance": 99}, DiffVerdict.SAME_SHAPE),
    ({"error": "forbidden"}, DiffVerdict.DIFFERENT),
    ({}, DiffVerdict.EMPTY),
])
def test_differ_verdicts(attacker, verdict):
    assert compare_responses({"id": 1, "balance": 10}, attacker).verdict == verdict


def test_volatile_fields_do_not_hide_a_leak():
    owner = {"id": 1, "created_at": "2026-01-01T00:00:00Z"}
    attacker = {"id": 1, "created_at": "2026-02-02T00:00:00Z"}
    assert compare_responses(owner, attacker).verdict == DiffVerdict.LEAK


@pytest.mark.parametrize("response", [
    (403, {"detail": "no"}),
    (200, {"error": "forbidden"}),  # 200, but nothing was exposed
])
def test_denials_are_not_findings(response):
    owner = (200, {"id": 1, "balance": 10})
    assert classify_all([entry({"user_a": owner, "user_b": response})], CONFIG) == []


def test_guest_leak_is_critical_and_admin_is_ignored():
    ok = (200, {"id": 1})
    found = classify_all(
        [entry({"user_a": ok, "admin": ok, "guest": ok})], CONFIG
    )
    assert [(f.attacker_role, f.severity.value) for f in found] == [
        ("guest", "critical")
    ]


# ------------------------------------------------------------------- reporters

@pytest.mark.parametrize("render", [render_json, render_sarif])
def test_reports_never_contain_tokens(render):
    report = render(leak_findings())
    assert "secret-" not in report
    assert "<USER_B_TOKEN>" in report


def test_sarif_fingerprint_ignores_object_ids():
    def result(path):
        return json.loads(render_sarif(leak_findings(path)))["runs"][0]["results"][0]

    first, second = result("/accounts/1"), result("/accounts/999")
    assert first["level"] == "error"
    assert first["partialFingerprints"] == second["partialFingerprints"]


def test_repro_escapes_shell_syntax_from_a_hostile_spec():
    post = Endpoint(method="POST", path="/accounts",
                    body_fields=[BodyField(name="$(id)`id`", type="string")])
    findings: list[Finding] = leak_findings()
    attach_setup_steps(findings, [post, ITEM], ROLES, BASE, frozenset({"admin"}))

    setup = findings[0].setup_curls[0]
    assert "\\$(id)\\`id\\`" in setup
    assert findings[0].repro_curl.endswith('/accounts/<ID>"')


# ------------------------------------------------------- end to end (VulnBank)

def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture
def vulnbank():
    """A fresh server per test, so one scan cannot affect the next."""
    url = f"http://127.0.0.1:{free_port()}"
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "target_app.main:app",
         "--port", url.rsplit(":", 1)[1], "--log-level", "warning"],
        cwd=ROOT,
    )
    try:
        for _ in range(100):
            try:
                httpx.get(f"{url}/health", timeout=1).raise_for_status()
                break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            pytest.fail("VulnBank did not start")
        yield url
    finally:
        server.terminate()
        server.wait(timeout=10)


def scan(url, tmp_path, *args):
    config = yaml.safe_load((ROOT / "config" / "authdiff.yaml").read_text())
    config["target_url"] = url
    path = tmp_path / "authdiff.yaml"
    path.write_text(yaml.safe_dump(config))
    return subprocess.run(
        [sys.executable, "-m", "authdiff", "scan",
         "--spec", f"{url}/openapi.json", "--config", str(path), *args],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )


def found(result):
    return {
        (f["type"], f["method"], f["path"], f["attacker_role"])
        for f in json.loads(result.stdout)["findings"]
    }


ACCOUNT = "/accounts/{account_id}"
READ_FINDINGS = {
    ("BOLA", "GET", ACCOUNT, "user_a"),
    ("BOLA", "GET", ACCOUNT, "user_b"),
    ("BFLA", "GET", "/admin/users", "user_a"),
    ("BFLA", "GET", "/admin/users", "user_b"),
}
WRITE_FINDINGS = {
    ("BOLA", "PUT", ACCOUNT, "user_a"),
    ("BOLA", "PUT", ACCOUNT, "user_b"),
}


def test_read_only_scan_finds_exactly_the_planted_bugs(vulnbank, tmp_path):
    result = scan(vulnbank, tmp_path, "--format", "json")
    assert result.returncode == 0, result.stderr
    # Exact equality: /statements and /health must stay silent.
    assert found(result) == READ_FINDINGS


def test_write_scan_finds_put_bola_and_cleans_up(vulnbank, tmp_path):
    result = scan(vulnbank, tmp_path, "--allow-writes", "--format", "json")
    assert result.returncode == 0, result.stderr
    assert found(result) == READ_FINDINGS | WRITE_FINDINGS
    assert "token-" not in result.stdout

    admin = {"Authorization": "Bearer token-admin"}
    leftovers = [
        i for i in range(3, 41)  # 1 and 2 are seed data
        if httpx.get(f"{vulnbank}/accounts/{i}", headers=admin).status_code != 404
    ]
    assert leftovers == []


@pytest.mark.parametrize("threshold, code", [("high", 1), ("critical", 0)])
def test_fail_on_exit_code(vulnbank, tmp_path, threshold, code):
    assert scan(vulnbank, tmp_path, "--fail-on", threshold).returncode == code


def test_unreachable_target_is_an_error_not_a_pass(tmp_path):
    url = f"http://127.0.0.1:{free_port()}"
    assert scan(url, tmp_path, "--fail-on", "high").returncode == 2
