"""Terminal report: a color-coded rich table of findings."""
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from authdiff.models import Finding, Severity

SEVERITY_STYLES = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
}


def render_findings(findings: list[Finding], console: Console | None = None) -> None:
    console = console or Console()

    if not findings:
        console.print("[bold green]No authorization flaws found.[/bold green]")
        return

    table = Table(title="AuthDiff findings", show_lines=True)
    table.add_column("Severity")
    table.add_column("Type")
    table.add_column("Endpoint")
    table.add_column("Attacker")
    table.add_column("Evidence")
    table.add_column("Proof of concept (curl)", overflow="fold")

    # Worst first, so the reader sees the most dangerous finding at the top.
    ordered = sorted(findings, key=lambda f: f.severity.rank, reverse=True)

    for finding in ordered:
        style = SEVERITY_STYLES[finding.severity]
        # escape(): text built from scanned data could contain "[...]",
        # which rich would treat as formatting tags. Escaping keeps the
        # output faithful and stops a hostile target from styling our table.
        table.add_row(
            f"[{style}]{finding.severity.value.upper()}[/{style}]",
            finding.type.value,
            escape(f"{finding.endpoint.method} {finding.endpoint.path}"),
            finding.attacker_role,
            escape(finding.evidence),
            escape("\n".join([*finding.setup_curls, finding.repro_curl])),
        )

    console.print(table)

    counts = {s: sum(1 for f in findings if f.severity == s) for s in Severity}
    summary = ", ".join(
        f"{count} {severity.value}" for severity, count in counts.items() if count
    )
    console.print(f"[bold]{len(findings)} finding(s):[/bold] {summary}")
