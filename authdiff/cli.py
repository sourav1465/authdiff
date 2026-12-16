"""Command-line entrypoint: ties parser, config, replayer, classifier, report."""
import asyncio
from enum import Enum
from pathlib import Path
from typing import Annotated

import httpx
import typer
import yaml
from rich.console import Console
from rich.markup import escape

from authdiff.classifier import DEFAULT_PRIVILEGED_ROLES, classify_all
from authdiff.graph import build_plans, find_edges
from authdiff.models import Endpoint, Finding, RoleConfig, Severity
from authdiff.replayer import NETWORK_ERROR_STATUS, PlanResults, replay_all
from authdiff.reporters.json_reporter import render_json
from authdiff.reporters.sarif_reporter import render_sarif
from authdiff.reporters.table import render_findings
from authdiff.repro import attach_setup_steps
from authdiff.roles import (
    AuthDiffConfig,
    build_request_plans,
    load_config,
)
from authdiff.spec_parser import ALL_METHODS, DEFAULT_METHODS, parse_endpoints

app = typer.Typer(help="AuthDiff: OpenAPI-driven API authorization auditor.")
# Status messages go to stderr so stdout holds only the report.
console = Console(stderr=True)


class OutputFormat(str, Enum):
    TABLE = "table"
    JSON = "json"
    SARIF = "sarif"


@app.callback()
def main() -> None:
    """Needed so Typer keeps `scan` as a named subcommand (authdiff scan ...)."""


async def _cleanup(created: list[tuple[str, str]], cfg: AuthDiffConfig) -> None:
    """DELETE every object the scan created: as its owner, then as admin."""
    if not created:
        return

    roles_by_name = {role.name: role for role in cfg.roles}
    admins = [r for r in cfg.roles if r.name in DEFAULT_PRIVILEGED_ROLES]
    leftovers: list[str] = []

    async def delete_as(path: str, role: RoleConfig) -> bool:
        # A fresh client per call, so no cookie carries across identities.
        try:
            async with httpx.AsyncClient(base_url=cfg.target_url, timeout=10.0) as client:
                response = await client.delete(
                    path, headers={"Authorization": f"Bearer {role.token}"}
                )
        except httpx.HTTPError:
            return False
        # 404/410 = already gone, e.g. deleted by the scan's own DELETE test.
        return 200 <= response.status_code < 300 or response.status_code in (404, 410)

    for path, owner_name in reversed(created):
        # Admin is the fallback: the owner may have lost rights if the
        # attacker's write changed the object (e.g. its owner or status).
        for role in [roles_by_name[owner_name], *admins]:
            if await delete_as(path, role):
                break
        else:
            leftovers.append(path)

    console.print(
        f"Cleanup: {len(created) - len(leftovers)}/{len(created)} test object(s) removed."
    )
    if leftovers:
        console.print(
            f"[yellow]Could not delete (remove by hand):[/yellow] "
            f"{escape(', '.join(leftovers))}"
        )


async def _scan_with_writes(
    endpoints: list[Endpoint], cfg: AuthDiffConfig
) -> list[PlanResults]:
    """Create objects, replay against them, and always clean up."""
    created: list[tuple[str, str]] = []
    try:
        plans = await build_plans(
            endpoints, cfg.roles, cfg.target_url,
            privileged_roles=DEFAULT_PRIVILEGED_ROLES, created=created,
        )
        # Without objects there is nothing to test for BOLA, and an empty
        # report would wrongly read as "secure".
        if find_edges(endpoints) and not created:
            console.print(
                "[red]Could not create any test object. Check that the target "
                "is running and the tokens are valid.[/red]"
            )
            raise typer.Exit(code=2)
        _print_plan_summary(endpoints, plans, cfg)
        return await replay_all(plans, cfg.roles, cfg.target_url)
    finally:
        # `finally` also runs on errors and Ctrl+C.
        await _cleanup(created, cfg)


def _print_plan_summary(endpoints, plans, cfg: AuthDiffConfig) -> None:
    # A plan with acting_role is ONE request; the others are sent by every role.
    total = sum(1 if p.acting_role else len(cfg.roles) for p in plans)
    console.print(
        f"Parsed {len(endpoints)} endpoint(s) -> {len(plans)} plan(s), "
        f"{total} request(s) against {cfg.target_url}"
    )


def _spec_uri(spec: str) -> str:
    """Repo-relative spec path for SARIF, with a fallback for URLs."""
    path = Path(spec)
    if path.is_file() and path.resolve().is_relative_to(Path.cwd()):
        return path.resolve().relative_to(Path.cwd()).as_posix()
    return "openapi.json"


def _report(
    findings: list[Finding], fmt: OutputFormat, output: Path | None, spec: str
) -> None:
    if fmt is OutputFormat.TABLE:
        if output is None:
            render_findings(findings, Console())
        else:
            with output.open("w", encoding="utf-8") as file:
                render_findings(findings, Console(file=file, width=160))
        return

    if fmt is OutputFormat.JSON:
        text = render_json(findings)
    else:
        text = render_sarif(findings, _spec_uri(spec))
    if output is None:
        # Not rich: it would wrap long lines and corrupt the JSON.
        typer.echo(text)
    else:
        output.write_text(text + "\n", encoding="utf-8")


@app.command()
def scan(
    spec: Annotated[str, typer.Option("--spec", help="URL or file path of openapi.json")],
    config: Annotated[str, typer.Option("--config", help="Path to authdiff.yaml")],
    allow_writes: Annotated[
        bool,
        typer.Option(
            "--allow-writes",
            help="Create test objects, try PUT/PATCH/DELETE on them, then delete "
                 "them. CHANGES DATA: use only on a test environment.",
        ),
    ] = False,
    output_format: Annotated[
        OutputFormat, typer.Option("--format", help="Report format.")
    ] = OutputFormat.TABLE,
    output: Annotated[
        Path | None,
        typer.Option("--output", help="Write the report to this file."),
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option("--fail-on", help="Exit 1 if a finding is at or above this."),
    ] = None,
) -> None:
    """Scan an API for BOLA and BFLA flaws (read-only unless --allow-writes)."""
    # Exit codes: 0 = passed, 1 = --fail-on threshold met, 2 = scan failed.
    # 1. Load config.
    try:
        cfg = load_config(config)
    except (OSError, ValueError, yaml.YAMLError) as error:
        console.print(f"[red]Could not load config:[/red] {escape(str(error))}")
        raise typer.Exit(code=2)

    # 2. Parse the spec. Write methods are only even loaded on opt-in.
    try:
        endpoints = parse_endpoints(
            spec, ALL_METHODS if allow_writes else DEFAULT_METHODS
        )
    except (httpx.HTTPError, OSError, ValueError) as error:
        console.print(f"[red]Could not load spec:[/red] {escape(str(error))}")
        raise typer.Exit(code=2)

    # 3. Build requests and 4. replay them as the roles.
    try:
        if allow_writes:
            all_results = asyncio.run(_scan_with_writes(endpoints, cfg))
        else:
            plans = build_request_plans(endpoints, cfg)
            _print_plan_summary(endpoints, plans, cfg)
            all_results = asyncio.run(replay_all(plans, cfg.roles, cfg.target_url))
    except typer.Exit:
        raise
    except Exception as error:
        # An uncaught error would exit 1, which CI reads as "flaws found".
        console.print(f"[red]Scan failed:[/red] {escape(repr(error))}")
        raise typer.Exit(code=2)

    all_replays = [result for entry in all_results for result in entry.results]
    failed = sum(1 for r in all_replays if r.status_code == NETWORK_ERROR_STATUS)

    # Nothing answered at all: an empty report here would read as "secure",
    # which is the worst possible lie for a security tool. Stop instead.
    if all_replays and failed == len(all_replays):
        console.print(
            f"[red]No request got a response. Is the target running at "
            f"{cfg.target_url}?[/red]"
        )
        raise typer.Exit(code=2)
    if failed:
        console.print(
            f"[yellow]Warning: {failed} request(s) got no response; "
            f"results may be incomplete.[/yellow]"
        )

    # 5. Classify, 6. report.
    findings = classify_all(all_results, cfg)
    if allow_writes:
        attach_setup_steps(
            findings, endpoints, cfg.roles, cfg.target_url, DEFAULT_PRIVILEGED_ROLES
        )
    try:
        _report(findings, output_format, output, spec)
    except OSError as error:
        console.print(f"[red]Could not write report:[/red] {escape(str(error))}")
        raise typer.Exit(code=2)

    if any(f.setup_curls for f in findings):
        console.print(
            "[yellow]To reproduce: run the POST first, then put the returned id "
            "in place of <ID>.[/yellow]"
        )

    # 7. CI gate.
    if fail_on and any(f.severity.rank >= fail_on.rank for f in findings):
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
