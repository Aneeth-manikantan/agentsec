"""Command-line entry point: `agentsec ...`."""

from __future__ import annotations

import json

import typer

app = typer.Typer(no_args_is_help=True, help="Compliance-aware agentic security for fintech.")
kg_app = typer.Typer(no_args_is_help=True, help="Knowledge graph commands.")
app.add_typer(kg_app, name="kg")


@kg_app.command("fetch")
def kg_fetch(force: bool = typer.Option(False, help="Re-download even if cached.")):
    """Download the knowledge sources."""
    from agentsec.kg.fetch import fetch_all

    fetch_all(force=force)


@kg_app.command("build")
def kg_build(fetch: bool = typer.Option(True, help="Fetch missing sources first.")):
    """Build data/knowledge.duckdb."""
    from agentsec.kg.build import build
    from agentsec.kg.fetch import fetch_all

    if fetch:
        typer.echo("Fetching sources...")
        fetch_all()
    typer.echo("Building knowledge graph...")
    build()


@kg_app.command("query")
def kg_query(kind: str = typer.Argument(..., help="technique | check | cve | aws | cwe | search"),
             value: str = typer.Argument(...)):
    """Ad-hoc lookups, for debugging."""
    from agentsec.kg.query import KnowledgeGraph

    kg = KnowledgeGraph()
    fn = {"technique": kg.technique, "check": kg.compliance_for_prowler_check, "cve": kg.cve_context,
          "aws": kg.techniques_for_aws_service, "cwe": kg.techniques_for_cwe,
          "search": kg.search_techniques}[kind]
    typer.echo(json.dumps(fn(value), indent=2, default=str))


if __name__ == "__main__":
    app()
