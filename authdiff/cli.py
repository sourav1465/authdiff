"""Command-line entrypoint: ties parser, config, replayer, classifier, report."""
import asyncio
from typing import Annotated

import httpx
import typer
import yaml
from rich.console import Console

from authdiff.classifier import classify_all
from authdiff.replayer import NETWORK_ERROR_STATUS, replay_all
from authdiff.reporters.table import render_findings
from authdiff.roles import build_request_plans, load_config
from authdiff.spec_parser import parse_endpoints

app = typer.Typer(help="AuthDiff: OpenAPI-driven API authorization auditor.")
console = Console()


@app.callback()
def main() -> None:
    """Needed so Typer keeps `scan` as a named subcommand (authdiff scan ...)."""


@app.command()
def scan(
    spec: Annotated[str, typer.Option("--spec", help="URL or file path of openapi.json")],
    config: Annotated[str, typer.Option("--config", help="Path to authdiff.yaml")],
) -> None:
    """Scan an API for BOLA and BFLA flaws."""
    # 1. Load config. Exit code 2 = "bad usage/setup", reserved so that
    #    later (v1.0) exit code 1 can mean "vulnerabilities found" for CI.
    try:
        cfg = load_config(config)
    except (OSError, ValueError, yaml.YAMLError) as error:
        console.print(f"[red]Could not load config:[/red] {error}")
        raise typer.Exit(code=2)

    # 2. Parse the spec into endpoints.
    try:
        endpoints = parse_endpoints(spec)
    except (httpx.HTTPError, OSError, ValueError) as error:
        console.print(f"[red]Could not load spec:[/red] {error}")
        raise typer.Exit(code=2)

    # 3. Resolve path params into concrete requests.
    plans = build_request_plans(endpoints, cfg)
    console.print(
        f"Parsed {len(endpoints)} endpoint(s) -> {len(plans)} request(s) "
        f"x {len(cfg.roles)} role(s) against {cfg.target_url}"
    )

    # 4. Replay as every role, 5. classify, 6. report.
    all_results = asyncio.run(replay_all(plans, cfg.roles, cfg.target_url))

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

    findings = classify_all(all_results, cfg)
    render_findings(findings, console)


if __name__ == "__main__":
    app()
