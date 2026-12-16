"""Hugging Face Space demonstration app (Gradio-compatible local demo)."""

from __future__ import annotations

from openscamdefense.core.models import AnalysisRequest
from openscamdefense.core.pipeline import DetectionPipeline

pipeline = DetectionPipeline()


def inspect_submission(text: str, url: str) -> str:
    """Analyze text and/or URL locally and format an explainable summary."""
    if not text.strip() and not url.strip():
        return "Provide a suspicious message, URL, or both."
    res = pipeline.analyze(AnalysisRequest(text=text or None, url=url or None))
    lines = [
        f"Risk Category: {res.risk_category.value.upper()} ({res.risk_score}/100 — uncalibrated heuristic index)",
        f"Uncertainty: {res.uncertainty.level.value.upper()}",
        f"Summary: {res.summary}",
        "",
        "Detected Indicators:",
    ]
    for ind in res.indicators:
        lines.append(f"- [{ind.severity.value.upper()}] {ind.title}: {ind.explanation}")
    if not res.indicators:
        lines.append("- None triggered (never a guarantee of safety).")
    lines.extend(["", "Recommended Actions:"])
    for idx, act in enumerate(res.recommended_actions, start=1):
        lines.append(f"{idx}. {act}")
    return "\n".join(lines)


if __name__ == "__main__":
    import gradio as gr  # type: ignore[import-not-found]

    demo = gr.Interface(
        fn=inspect_submission,
        inputs=[
            gr.Textbox(label="Suspicious Message", lines=5),
            gr.Textbox(label="Suspicious URL (never visited)"),
        ],
        outputs=gr.Textbox(label="OpenScamDefense Assessment", lines=16),
        title="OpenScamDefense Demo",
        description="Local-first, explainable scam & phishing analyzer (Apache-2.0).",
    )
    demo.launch()
