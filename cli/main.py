"""Command-line interface for OpenScamDefense."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

import click
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from openscamdefense import __version__
from openscamdefense.benchmarks.leaderboard import run_leaderboard
from openscamdefense.benchmarks.runner import OpenScamBenchRunner, format_benchmark_markdown
from openscamdefense.core.country_packs import CountryPackRegistry
from openscamdefense.core.models import AnalysisRequest, AnalysisResult, RiskCategory
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.core.storage import SQLiteAnalysisStore
from openscamdefense.detectors.conversation import SQLiteConversationStore
from openscamdefense.intelligence.store import LocalIntelDB
from openscamdefense.providers.hf_provider import HFTransformersProvider
from openscamdefense.providers.local_statistical import LocalStatisticalProvider
from openscamdefense.providers.ollama_provider import OllamaProvider
from openscamdefense.providers.onnx_provider import ONNXProvider
from openscamdefense.providers.registry import ModelRegistry, compute_sha256
from openscamdefense.providers.rule_only import RuleOnlyProvider

console = Console()

_RISK_COLORS = {
    RiskCategory.LOW: "green",
    RiskCategory.MODERATE: "yellow",
    RiskCategory.HIGH: "red",
    RiskCategory.CRITICAL: "bold red",
}


def _render_result(result: AnalysisResult) -> None:
    color = _RISK_COLORS.get(result.risk_category, "white")
    header = (
        f"[{color}]Risk Category: {result.risk_category.value.upper()}[/{color}]  |  "
        f"Heuristic Index: {result.risk_score}/100  |  "
        f"Uncertainty: {result.uncertainty.level.value.upper()}"
    )
    console.print(Panel(f"{header}\n\n{result.summary}", title=f"OpenScamDefense ({result.analysis_id})"))

    if result.indicators:
        table = Table(title="Detected Indicators", show_lines=True)
        table.add_column("Severity", style="bold")
        table.add_column("Category")
        table.add_column("Indicator")
        table.add_column("Explanation")
        for ind in result.indicators:
            table.add_row(ind.severity.value.upper(), ind.category.value, ind.title, ind.explanation)
        console.print(table)

    console.print("\n[bold]Recommended Defensive Actions:[/bold]")
    for idx, act in enumerate(result.recommended_actions, start=1):
        console.print(f"  {idx}. {act}")

    console.print("\n[dim]Limitations & Safety Notice:[/dim]")
    for lim in result.limitations:
        console.print(f"  [dim]- {lim}[/dim]")


def _exit_code_for_risk(result: AnalysisResult) -> int:
    if result.risk_category in {RiskCategory.HIGH, RiskCategory.CRITICAL}:
        return 2
    if result.risk_category == RiskCategory.MODERATE:
        return 1
    return 0


@click.group(help="OpenScamDefense — Local-first, explainable scam and phishing defense CLI.")
@click.version_option(version=__version__)
def main() -> None:
    pass


@main.command("analyze-text")
@click.argument("text", required=False)
@click.option("--file", "file_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), help="Read suspicious text from a UTF-8 file.")
@click.option("--json", "as_json", is_flag=True, help="Output structured JSON.")
@click.option("--save", is_flag=True, help="Opt-in to save result to local SQLite history.")
@click.option("--exit-code", is_flag=True, help="Exit 1 for moderate risk, 2 for high/critical risk.")
@click.option("--use-local-ml", is_flag=True, help="Enable local statistical Naive Bayes advisory model.")
def analyze_text_cmd(
    text: Optional[str],
    file_path: Optional[Path],
    as_json: bool,
    save: bool,
    exit_code: bool,
    use_local_ml: bool,
) -> None:
    """Analyze a suspicious text message or email body."""
    content = text
    if file_path is not None:
        content = file_path.read_text(encoding="utf-8")
    elif content is None and not sys.stdin.isatty():
        content = sys.stdin.read()

    if not content or not content.strip():
        raise click.UsageError("Provide TEXT argument, --file, or stdin input.")

    provider = LocalStatisticalProvider() if use_local_ml else None
    pipeline = DetectionPipeline(provider=provider, store=SQLiteAnalysisStore() if save else None)
    result = pipeline.analyze_text(content, save_to_history=save)
    if as_json:
        click.echo(result.model_dump_json(indent=2))
    else:
        _render_result(result)
    if exit_code:
        raise SystemExit(_exit_code_for_risk(result))


@main.command("analyze-url")
@click.argument("url")
@click.option("--json", "as_json", is_flag=True, help="Output structured JSON.")
@click.option("--save", is_flag=True, help="Opt-in to save result to local SQLite history.")
@click.option("--exit-code", is_flag=True, help="Exit 1 for moderate risk, 2 for high/critical risk.")
def analyze_url_cmd(url: str, as_json: bool, save: bool, exit_code: bool) -> None:
    """Analyze a suspicious URL strictly offline (never visits the destination)."""
    pipeline = DetectionPipeline(store=SQLiteAnalysisStore() if save else None)
    result = pipeline.analyze_url(url, save_to_history=save)
    if as_json:
        click.echo(result.model_dump_json(indent=2))
    else:
        _render_result(result)
    if exit_code:
        raise SystemExit(_exit_code_for_risk(result))


@main.command("analyze-email")
@click.argument("eml_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Output structured JSON.")
@click.option("--save", is_flag=True, help="Opt-in to save result to local SQLite history.")
@click.option("--exit-code", is_flag=True, help="Exit 1 for moderate risk, 2 for high/critical risk.")
def analyze_email_cmd(eml_path: Path, as_json: bool, save: bool, exit_code: bool) -> None:
    """Parse and analyze a raw .eml / RFC 5322 email file strictly offline."""
    pipeline = DetectionPipeline(store=SQLiteAnalysisStore() if save else None)
    result = pipeline.analyze_email(eml_path.read_bytes(), save_to_history=save)
    if as_json:
        click.echo(result.model_dump_json(indent=2))
    else:
        _render_result(result)
    if exit_code:
        raise SystemExit(_exit_code_for_risk(result))


@main.command("analyze-image")
@click.argument("image_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Output structured JSON.")
@click.option("--save", is_flag=True, help="Opt-in to save result to local SQLite history.")
@click.option("--exit-code", is_flag=True, help="Exit 1 for moderate risk, 2 for high/critical risk.")
def analyze_image_cmd(image_path: Path, as_json: bool, save: bool, exit_code: bool) -> None:
    """Inspect a screenshot or QR image locally (OpenCV QR + optional local OCR)."""
    pipeline = DetectionPipeline(store=SQLiteAnalysisStore() if save else None)
    result = pipeline.analyze_image(image_path.read_bytes(), save_to_history=save)
    if as_json:
        click.echo(result.model_dump_json(indent=2))
    else:
        _render_result(result)
    if exit_code:
        raise SystemExit(_exit_code_for_risk(result))


@main.command("analyze")
@click.option("--text", default=None, help="Suspicious message text.")
@click.option("--url", default=None, help="Suspicious URL.")
@click.option("--json", "as_json", is_flag=True, help="Output structured JSON.")
@click.option("--save", is_flag=True, help="Opt-in to save result to local SQLite history.")
def analyze_combined_cmd(text: Optional[str], url: Optional[str], as_json: bool, save: bool) -> None:
    """Analyze text and/or URL together."""
    if not text and not url:
        raise click.UsageError("Provide at least --text or --url.")
    pipeline = DetectionPipeline(store=SQLiteAnalysisStore() if save else None)
    result = pipeline.analyze(AnalysisRequest(text=text, url=url, save_to_history=save))
    if as_json:
        click.echo(result.model_dump_json(indent=2))
    else:
        _render_result(result)


@main.command("analyze-conversation")
@click.argument("conversation_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--format-hint", default="auto", show_default=True, help="auto, whatsapp, telegram, email_thread, transcript")
@click.option("--save", is_flag=True, help="Save encrypted conversation timeline locally.")
@click.option("--json", "as_json", is_flag=True, help="Output structured JSON.")
def analyze_conversation_cmd(conversation_file: Path, format_hint: str, save: bool, as_json: bool) -> None:
    """Analyze an exported WhatsApp/Telegram/SMS/email conversation for grooming and escalation."""
    pipeline = DetectionPipeline()
    conv_store = SQLiteConversationStore() if save else None
    result = pipeline.analyze_conversation(
        conversation_file.read_text(encoding="utf-8", errors="ignore"),
        format_hint=format_hint,
        save_to_history=save,
        conversation_store=conv_store,
    )
    if as_json:
        click.echo(result.model_dump_json(indent=2))
    else:
        console.print(Panel(f"{result.risk_category.value.upper()} ({result.risk_score}/100)\n\n{result.summary}", title=f"Conversation Timeline ({result.conversation_id})"))


@main.command("analyze-document")
@click.argument("doc_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--json", "as_json", is_flag=True, help="Output structured JSON.")
def analyze_document_cmd(doc_path: Path, as_json: bool) -> None:
    """Inspect a PDF, DOCX, or XLSX file offline without executing macros or scripts."""
    pipeline = DetectionPipeline()
    result = pipeline.analyze_document(doc_path.read_bytes(), filename=doc_path.name)
    if as_json:
        click.echo(result.model_dump_json(indent=2))
    else:
        console.print(Panel(f"{result.risk_category.value.upper()} ({result.risk_score}/100)\n\n{result.summary}", title=f"Document Inspection ({result.format_name})"))


@main.command("analyze-voice")
@click.option("--audio", "audio_path", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional WAV/MP3/M4A/OGG path.")
@click.option("--transcript", default="", help="Optional call/voicemail transcript.")
@click.option("--json", "as_json", is_flag=True, help="Output structured JSON.")
def analyze_voice_cmd(audio_path: Optional[Path], transcript: str, as_json: bool) -> None:
    """Inspect a voice recording and/or call transcript offline."""
    if not audio_path and not transcript:
        raise click.UsageError("Provide at least --audio or --transcript.")
    pipeline = DetectionPipeline()
    raw_bytes = audio_path.read_bytes() if audio_path else None
    result = pipeline.analyze_voice(audio_bytes=raw_bytes, transcript=transcript)
    if as_json:
        click.echo(result.model_dump_json(indent=2))
    else:
        console.print(Panel(f"{result.risk_category.value.upper()} ({result.risk_score}/100)\n\n{result.summary}", title="Voice Scam Shield"))


_RISK_ORDER = {"low": 0, "moderate": 1, "high": 2, "critical": 3}


@main.command("analyze-batch")
@click.option(
    "--input-file",
    "input_file",
    required=True,
    type=click.Path(exists=True, dir_okay=False, readable=True, path_type=Path),
    help="Path to a sanitized JSONL file where each line has 'text' and/or 'url' (optional 'id').",
)
@click.option(
    "--output-file",
    "output_file",
    type=click.Path(dir_okay=False, writable=True, path_type=Path),
    default=None,
    help="Optional JSONL path to write per-record triage results (never persists raw input bodies).",
)
@click.option(
    "--min-risk",
    "min_risk",
    type=click.Choice(["low", "moderate", "high", "critical"], case_sensitive=False),
    default="low",
    show_default=True,
    help="Only emit records at or above this risk category to --output-file.",
)
@click.option("--max-lines", default=10_000, show_default=True, type=int, help="Maximum non-empty JSONL lines to process.")
@click.option("--max-bytes", default=25 * 1024 * 1024, show_default=True, type=int, help="Maximum input file size in bytes.")
@click.option("--json", "as_json", is_flag=True, help="Output structured JSON summary.")
def analyze_batch_cmd(
    input_file: Path,
    output_file: Optional[Path],
    min_risk: str,
    max_lines: int,
    max_bytes: int,
    as_json: bool,
) -> None:
    """Offline batch triage of a sanitized JSONL file of messages and/or URLs."""
    resolved = input_file.resolve()
    if not resolved.is_file():
        raise click.BadParameter("Input path must be a regular file.", param_hint="--input-file")
    if max_lines < 1:
        raise click.BadParameter("--max-lines must be >= 1.", param_hint="--max-lines")
    file_size = resolved.stat().st_size
    if file_size > max_bytes:
        raise click.ClickException(
            f"Input file exceeds safety bound ({file_size} bytes > {max_bytes} bytes). Use --max-bytes to override."
        )

    pipeline = DetectionPipeline()
    min_rank = _RISK_ORDER[min_risk.lower()]
    counts = {"low": 0, "moderate": 0, "high": 0, "critical": 0}
    processed = 0
    emitted = 0
    malformed = 0
    truncated = False
    out_records: list[dict[str, object]] = []

    with resolved.open("r", encoding="utf-8", errors="replace") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            if processed + malformed >= max_lines:
                truncated = True
                break
            try:
                row = json.loads(stripped)
            except json.JSONDecodeError:
                malformed += 1
                out_records.append({"line": line_no, "error": "malformed_json"})
                continue
            if not isinstance(row, dict):
                malformed += 1
                out_records.append({"line": line_no, "error": "expected_json_object"})
                continue

            text_val = row.get("text")
            url_val = row.get("url")
            text_str = str(text_val) if isinstance(text_val, str) and text_val.strip() else None
            url_str = str(url_val) if isinstance(url_val, str) and url_val.strip() else None
            if not text_str and not url_str:
                malformed += 1
                out_records.append({"line": line_no, "error": "missing_text_and_url"})
                continue

            res = pipeline.analyze(AnalysisRequest(text=text_str, url=url_str))
            cat = res.risk_category.value
            counts[cat] = counts.get(cat, 0) + 1
            processed += 1

            if _RISK_ORDER[cat] >= min_rank:
                record: dict[str, object] = {
                    "line": line_no,
                    "risk_category": cat,
                    "risk_score": round(res.risk_score, 2),
                    "uncertainty": res.uncertainty.level.value,
                    "indicator_ids": [ind.id for ind in res.indicators],
                    "summary": res.summary,
                }
                if "id" in row and row["id"] is not None:
                    record["id"] = str(row["id"])[:120]
                out_records.append(record)
                emitted += 1

    if output_file is not None:
        output_file.parent.mkdir(parents=True, exist_ok=True)
        with output_file.open("w", encoding="utf-8") as out_handle:
            for rec in out_records:
                out_handle.write(json.dumps(rec, ensure_ascii=False) + "\n")

    summary = {
        "processed": processed,
        "emitted": emitted,
        "malformed": malformed,
        "truncated": truncated,
        "min_risk": min_risk.lower(),
        "counts": counts,
        "output_file": str(output_file) if output_file is not None else None,
    }
    if as_json:
        click.echo(json.dumps(summary, indent=2))
        return

    table = Table(title="OpenScamDefense Offline Batch Triage Summary")
    table.add_column("Metric")
    table.add_column("Count", justify="right")
    table.add_row("Processed", str(processed))
    table.add_row("CRITICAL", str(counts["critical"]))
    table.add_row("HIGH", str(counts["high"]))
    table.add_row("MODERATE", str(counts["moderate"]))
    table.add_row("LOW", str(counts["low"]))
    table.add_row("Malformed / Skipped", str(malformed))
    if output_file is not None:
        table.add_row(f"Emitted (>={min_risk.upper()})", str(emitted))
    console.print(table)
    if truncated:
        console.print(f"[yellow]Stopped at --max-lines={max_lines} safety bound.[/yellow]")


@main.group("models")
def models_group() -> None:
    """Discover registered models, check compatibility, and verify checksums."""


@models_group.command("list")
def models_list() -> None:
    registry = ModelRegistry()
    table = Table(title="Registered OpenScamDefense Models (trust_remote_code=False)")
    table.add_column("Model ID")
    table.add_column("Provider")
    table.add_column("License")
    table.add_column("Languages")
    for spec in registry.list_models():
        table.add_row(spec.model_id, spec.provider.value, spec.license, ", ".join(spec.languages))
    console.print(table)


@models_group.command("check")
@click.argument("model_id")
def models_check(model_id: str) -> None:
    registry = ModelRegistry()
    report = registry.check_compatibility(model_id)
    click.echo(json.dumps({"model_id": model_id, **report}, indent=2))


@models_group.command("hash")
@click.argument("artifact_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def models_hash(artifact_path: Path) -> None:
    """Compute SHA-256 digest of a local model artifact."""
    click.echo(compute_sha256(artifact_path))


@main.group("history")
def history_group() -> None:
    """Manage opt-in local SQLite analysis history."""


@history_group.command("list")
@click.option("--limit", default=20, show_default=True)
def history_list(limit: int) -> None:
    store = SQLiteAnalysisStore()
    items = store.list_recent(limit=limit)
    if not items:
        console.print("No saved analysis history.")
        return
    table = Table(title="Saved Local Analysis History")
    table.add_column("ID")
    table.add_column("Type")
    table.add_column("Risk")
    table.add_column("Score")
    table.add_column("Preview (Redacted)")
    for item in items:
        table.add_row(
            item.analysis_id,
            item.input_type.value,
            item.risk_category.value.upper(),
            str(item.risk_score),
            item.input_preview,
        )
    console.print(table)


@history_group.command("show")
@click.argument("analysis_id")
def history_show(analysis_id: str) -> None:
    store = SQLiteAnalysisStore()
    item = store.get(analysis_id)
    if not item:
        raise click.ClickException(f"Analysis '{analysis_id}' not found.")
    _render_result(item)


@history_group.command("delete")
@click.argument("analysis_id")
def history_delete(analysis_id: str) -> None:
    store = SQLiteAnalysisStore()
    if store.delete(analysis_id):
        console.print(f"Deleted analysis '{analysis_id}'.")
    else:
        raise click.ClickException(f"Analysis '{analysis_id}' not found.")


@history_group.command("clear")
@click.confirmation_option(prompt="Delete ALL locally saved analysis history?")
def history_clear() -> None:
    store = SQLiteAnalysisStore()
    count = store.clear_all()
    console.print(f"Cleared {count} record(s) from local history.")


@main.command("benchmark")
@click.option("--dataset", type=click.Path(exists=True, dir_okay=False, path_type=Path), default=None, help="Optional JSONL benchmark path.")
@click.option("--json", "as_json", is_flag=True, help="Output JSON metrics.")
@click.option("--output-md", type=click.Path(dir_okay=False, path_type=Path), default=None, help="Write Markdown report to path.")
def benchmark_cmd(dataset: Optional[Path], as_json: bool, output_md: Optional[Path]) -> None:
    """Run OpenScamBench evaluation suite and report reproducible metrics."""
    runner = OpenScamBenchRunner(dataset_path=dataset)
    report = runner.run()
    if output_md is not None:
        output_md.parent.mkdir(parents=True, exist_ok=True)
        output_md.write_text(format_benchmark_markdown(report), encoding="utf-8")
        console.print(f"Benchmark report written to {output_md}")

    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    table = Table(title=f"OpenScamBench Results ({report['dataset_name']})")
    table.add_column("Metric")
    table.add_column("Value", justify="right")
    for k in [
        "total_samples",
        "accuracy",
        "precision",
        "recall",
        "f1_score",
        "false_positive_rate",
        "false_negative_rate",
        "legitimate_fpr",
        "adversarial_recall",
        "multilingual_recall",
        "mean_latency_ms",
        "p95_latency_ms",
        "rss_memory_mb",
    ]:
        table.add_row(k, str(report[k]))
    console.print(table)


@main.command("info")
def info_cmd() -> None:
    """Show active detectors, model providers, and privacy posture."""
    pipeline = DetectionPipeline()
    console.print(f"[bold]OpenScamDefense v{__version__}[/bold] (Apache-2.0)")
    console.print("Mode: Local-first, offline-capable, zero mandatory telemetry.\n")
    console.print("[bold]Detectors:[/bold]")
    for d in pipeline.detectors:
        console.print(f"  - {d.name} v{d.version} ({', '.join(i.value for i in d.supported_inputs)})")
    console.print("\n[bold]Model Providers:[/bold]")
    for p in [
        RuleOnlyProvider(),
        LocalStatisticalProvider(),
        ONNXProvider(),
        HFTransformersProvider(),
        OllamaProvider(enabled=False),
    ]:
        st = p.status()
        console.print(f"  - {st.name}: enabled={st.enabled}, available={st.available} — {st.details}")


@main.command("serve")
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8000, show_default=True, type=int)
def serve_cmd(host: str, port: int) -> None:
    """Start the local FastAPI REST backend."""
    uvicorn.run("openscamdefense.api.app:app", host=host, port=port, reload=False)


@main.command("countries")
@click.option("--code", default=None, help="Inspect details for one country pack code (e.g., PK).")
@click.option("--json", "as_json", is_flag=True, help="Output JSON.")
def countries_cmd(code: Optional[str], as_json: bool) -> None:
    """List localized country packs or inspect one regional pack."""
    registry = CountryPackRegistry.load()
    if code:
        detail = registry.to_detail_dict(code)
        if detail is None:
            raise click.ClickException(f"Country pack '{code}' not found.")
        if as_json:
            click.echo(json.dumps(detail, indent=2, ensure_ascii=False))
            return
        console.print(f"[bold]{detail['country_name']} ({detail['country_code']})[/bold]")
        console.print(f"Languages: {', '.join(detail['languages'])}")
        console.print(f"Payment Systems: {', '.join(detail['payment_systems'])}")
        console.print(f"Official Domains: {', '.join(detail['official_domains'])}")
        return

    summaries = registry.to_summary_list()
    if as_json:
        click.echo(json.dumps(summaries, indent=2, ensure_ascii=False))
        return
    table = Table(title="OpenScamDefense Regional Country Packs")
    table.add_column("Code")
    table.add_column("Country")
    table.add_column("Languages")
    table.add_column("Rules", justify="right")
    table.add_column("Official Domains", justify="right")
    for item in summaries:
        table.add_row(
            item["country_code"],
            item["country_name"],
            ", ".join(item["languages"]),
            str(item["rule_count"]),
            str(item["official_domain_count"]),
        )
    console.print(table)


@main.command("leaderboard")
@click.option("--output", type=click.Path(dir_okay=False, path_type=Path), default=Path("benchmarks/results/LEADERBOARD.md"))
@click.option("--json", "as_json", is_flag=True, help="Output JSON reports.")
def leaderboard_cmd(output: Path, as_json: bool) -> None:
    """Run OpenScamBench v1-v4 and generate the reproducible leaderboard."""
    root = Path(__file__).resolve().parent.parent
    out_path = root / output if not output.is_absolute() else output
    reports = run_leaderboard(root=root, output_path=out_path)
    if as_json:
        click.echo(json.dumps(reports, indent=2))
        return
    console.print(f"Generated OpenScamBench leaderboard at {out_path} ({len(reports)} suite(s)).")


@main.command("intel-match")
@click.argument("value")
@click.option("--db", type=click.Path(dir_okay=False, path_type=Path), default=None, help="Optional LocalIntelDB SQLite path.")
@click.option("--json", "as_json", is_flag=True, help="Output JSON.")
def intel_match_cmd(value: str, db: Optional[Path], as_json: bool) -> None:
    """Check a URL, domain, or text against the local offline OpenScamIntel database."""
    intel_db = LocalIntelDB(db_path=db)
    matches = intel_db.match_offline(text=value, urls=[value] if "." in value else ())
    serialized = [
        {
            "indicator_id": m.indicator_id,
            "type": m.indicator_type.value,
            "value": m.normalized_value,
            "pattern_value": m.pattern_value,
            "confidence": m.confidence,
            "source_reliability": m.source_reliability,
            "campaign_id": m.campaign_id,
        }
        for m in matches
    ]
    if as_json:
        click.echo(json.dumps(serialized, indent=2))
        return
    console.print(f"Found {len(serialized)} local active threat-intel match(es).")
    for item in serialized:
        console.print(f"  - [{item['type']}] {item['value']} (confidence={item['confidence']})")


@main.command("mcp-serve")
def mcp_serve_cmd() -> None:
    """Start the OpenScamGuard MCP stdio server (JSON-RPC 2.0)."""
    from openscamdefense.integrations.mcp import OpenScamGuardMCPServer

    OpenScamGuardMCPServer().serve_stdio()


@main.command("recovery")
@click.option("--scenario", required=True, help="Scenario (e.g., shared_otp, sent_money, cryptocurrency_fraud).")
@click.option("--country", default=None, help="Optional country code (e.g., PK, US, UK, IN).")
@click.option("--json", "as_json", is_flag=True, help="Output JSON.")
def recovery_cmd(scenario: str, country: Optional[str], as_json: bool) -> None:
    """Generate a guided post-incident recovery plan (never collects passwords/OTPs)."""
    from openscamdefense.core.recovery import format_incident_summary_markdown, generate_recovery_plan

    try:
        plan = generate_recovery_plan(scenario=scenario, country_code=country)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    if as_json:
        click.echo(plan.model_dump_json(indent=2))
        return
    console.print(format_incident_summary_markdown(plan))


@main.command("hardware-profile")
@click.option("--json", "as_json", is_flag=True, help="Output JSON.")
def hardware_profile_cmd(as_json: bool) -> None:
    """Detect CPU, RAM, GPU, disk, and recommended local AI operating profile."""
    from openscamdefense.providers.model_manager import LocalModelManager

    hw = LocalModelManager().hardware_snapshot()
    if as_json:
        click.echo(hw.model_dump_json(indent=2))
        return
    console.print(
        f"CPU={hw.cpu_count} | RAM={hw.available_ram_gb}/{hw.total_ram_gb} GB | "
        f"Free Disk={hw.free_disk_gb} GB | Accelerator={hw.accelerator}"
    )
    console.print(f"Recommended Profile: [bold]{hw.recommended_profile.value.upper()}[/bold]")


@main.command("education")
@click.option("--track", default="all", help="Track filter: all, general, elderly, school, employee.")
@click.option("--json", "as_json", is_flag=True, help="Output JSON.")
def education_cmd(track: str, as_json: bool) -> None:
    """List sanitized scam-awareness training exercises."""
    from openscamdefense.core.education import EducationModuleService

    items = EducationModuleService().list_exercises(track=track)
    if as_json:
        click.echo(json.dumps([i.model_dump() for i in items], indent=2))
        return
    table = Table(title=f"OpenScamDefense Education ({track})")
    table.add_column("ID")
    table.add_column("Track")
    table.add_column("Title")
    for ex in items:
        table.add_row(ex.exercise_id, ex.track, ex.title)
    console.print(table)


if __name__ == "__main__":
    main()
