"""Command-line interface.

Defensive use only. Castalia checks a domain you own or are authorized to check.
It reads public DNS, makes one homepage request, and looks up the registration
record. It does not scan ports, crawl, or guess names.
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from castalia import __version__
from castalia.catalog import CATALOG
from castalia.domain import DomainError, normalize_domain, validate_selector
from castalia.models import parse_severity
from castalia.report import render, render_html, render_json
from castalia.scan import run_check

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help=(
        "A clear spring of advice a non-technical owner can act on.\n\n"
        "Defensive use only. Castalia writes a plain-English posture report for a "
        "domain you own or are authorized to check. It will not run until you say so."
    ),
)
checks_app = typer.Typer(help="Inspect the built-in checks.", no_args_is_help=True)
app.add_typer(checks_app, name="checks")


def clock() -> datetime:
    """Wall clock for expiry checks. Tests replace this."""
    return datetime.now(UTC)


def live_clients():
    """Construct the real DNS, HTTPS, and RDAP clients. Imported lazily so a refusal stays offline."""
    from castalia.clients import DnsLive, PageLive, RdapLive

    return DnsLive(), PageLive(), RdapLive()


def _emit(rendered: str, output_format: str) -> None:
    if output_format != "pretty" or not sys.stdout.isatty():
        typer.echo(rendered, nl=False)
        return
    console = Console()
    styles = {
        "CRITICAL": "bold red",
        "HIGH": "bold yellow",
        "MEDIUM": "cyan",
        "LOW": "dim",
        "INFO": "dim",
        "SKIPPED": "bold yellow",
        "NOTE": "dim",
    }
    lines = rendered.splitlines()
    for index, line in enumerate(lines):
        style = None
        for prefix, candidate in styles.items():
            if line.startswith(prefix):
                style = candidate
                break
        if line.startswith("Grade F") or line.startswith("Grade D"):
            style = "bold yellow"
        console.print(
            line,
            style=style,
            highlight=False,
            markup=False,
            end="\n" if index < len(lines) - 1 or rendered.endswith("\n") else "",
        )


def _version(value: bool) -> None:
    if value:
        typer.echo(f"castalia {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", "-V", callback=_version, is_eager=True, help="Show the version and exit."),
    ] = False,
) -> None:
    """Castalia reports on one domain you are allowed to check."""


@app.command("check")
def check(
    domain: Annotated[str, typer.Argument(help="Domain you are allowed to check, for example yourdomain.com.")],
    i_own_this: Annotated[
        bool,
        typer.Option(
            "--i-own-this",
            help="Confirm you own this domain or you are authorized to check it.",
        ),
    ] = False,
    authorized: Annotated[
        bool,
        typer.Option("--authorized", help="Same confirmation as --i-own-this."),
    ] = False,
    dkim_selector: Annotated[
        list[str] | None,
        typer.Option(
            "--dkim-selector",
            "-s",
            help="DKIM selector to look up. Repeat for each one. Castalia does not guess.",
        ),
    ] = None,
    output_format: Annotated[
        str,
        typer.Option("--format", "-f", help="pretty, html, or json."),
    ] = "pretty",
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Also write the selected format to this file."),
    ] = None,
    html: Annotated[
        Path | None,
        typer.Option("--html", help="Also write the HTML report to this path."),
    ] = None,
    json_path: Annotated[
        Path | None,
        typer.Option("--json", help="Also write the JSON report to this path."),
    ] = None,
    fail_on: Annotated[
        str,
        typer.Option(
            "--fail-on",
            help="Exit 2 at this severity or above: critical, high, medium, low, info, none.",
        ),
    ] = "none",
    no_write: Annotated[
        bool,
        typer.Option("--no-write", help="Do not write castalia-report.html and castalia-report.json."),
    ] = False,
) -> None:
    """Check one domain and write a plain-English report."""
    if not i_own_this and not authorized:
        typer.echo(
            "castalia: pass --i-own-this (or --authorized) to confirm you own this domain "
            "or you are allowed to check it. Castalia does not run without that.",
            err=True,
        )
        raise typer.Exit(code=1)
    try:
        parse_severity(fail_on)
        target = normalize_domain(domain)
        selectors = [validate_selector(item) for item in (dkim_selector or [])]
        kind = output_format.strip().lower()
        if kind not in {"pretty", "html", "json"}:
            raise ValueError(f"unknown format {output_format!r}; expected one of: pretty, html, json")
    except (DomainError, ValueError) as exc:
        typer.echo(f"castalia: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    dns, page, rdap = live_clients()
    healthy = getattr(dns, "healthy", None)
    if healthy is not None and not healthy(target.ascii_domain):
        typer.echo(
            "castalia: this machine's DNS resolver did not return basic records (NS for the "
            "top-level domain), so SPF, DMARC, DKIM, CAA, and DNSSEC results would be wrong. "
            "Castalia stopped instead of reporting records as missing. Try another network "
            "or resolver.",
            err=True,
        )
        raise typer.Exit(code=1)
    report = run_check(
        target,
        selectors=selectors,
        dns=dns,
        page=page,
        rdap=rdap,
        fail_on=fail_on,
        now=clock(),
    )
    rendered = render(report, kind)
    _emit(rendered, kind)
    if out is not None:
        out.write_text(rendered, encoding="utf-8")
    if html is not None:
        html.write_text(render_html(report), encoding="utf-8")
    if json_path is not None:
        json_path.write_text(render_json(report), encoding="utf-8")
    if not no_write and kind == "pretty" and out is None and html is None and json_path is None:
        Path("castalia-report.html").write_text(render_html(report), encoding="utf-8")
        Path("castalia-report.json").write_text(render_json(report), encoding="utf-8")
        typer.echo("Wrote castalia-report.html    castalia-report.json", err=True)
    if report.failed:
        raise typer.Exit(code=2)


@checks_app.command("list")
def checks_list() -> None:
    """List every finding Castalia can write."""
    rows = [item for item in CATALOG.values() if item.kind != "pass"]
    for item in rows:
        typer.echo(f"{item.id:<22} {item.severity.value:<10} {item.title}")
    typer.echo(f"{len(rows)} checks")


@app.command()
def explain(
    check_id: Annotated[str, typer.Argument(help="Check id, for example CASTALIA-DMARC-001.")],
) -> None:
    """Explain one check in plain language."""
    item = CATALOG.get(check_id.strip().upper())
    if item is None:
        typer.echo(f"castalia: unknown check {check_id}. Run `castalia checks list`.", err=True)
        raise typer.Exit(code=1)
    typer.echo(f"{item.id}  {item.title}")
    typer.echo(f"Severity: {item.severity.value}")
    typer.echo(f"Kind: {item.kind}")
    typer.echo("")
    typer.echo(item.why)
    typer.echo("")
    typer.echo(f"What to do: {item.fix}")
    if item.who:
        typer.echo("")
        typer.echo(f"Who can do this: {item.who}")
