import type { AnalysisResult } from "../types/analysis";

function triggerDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function exportAsJson(result: AnalysisResult): void {
  triggerDownload(
    `${result.analysis_id}.json`,
    JSON.stringify(result, null, 2),
    "application/json"
  );
}

export function exportAsText(result: AnalysisResult): void {
  const lines: string[] = [
    `OpenScamDefense Report (${result.analysis_id})`,
    `Analyzed At: ${result.analyzed_at}`,
    `Risk Category: ${result.risk_category.toUpperCase()}`,
    `Heuristic Risk Index: ${result.risk_score} / 100`,
    `Uncertainty: ${result.uncertainty.level.toUpperCase()}`,
    "",
    `Summary: ${result.summary}`,
    "",
    "Why this may be suspicious:",
    ...(result.indicators.length
      ? result.indicators.map(
          (i) => `- [${i.severity.toUpperCase()}] ${i.title}: ${i.explanation}`
        )
      : ["- No specific scam patterns matched."]),
    "",
    "Recommended defensive actions:",
    ...result.recommended_actions.map((a, idx) => `${idx + 1}. ${a}`),
    "",
    "Limitations:",
    ...result.limitations.map((l) => `- ${l}`),
  ];

  triggerDownload(
    `${result.analysis_id}.txt`,
    lines.join("\n"),
    "text/plain;charset=utf-8"
  );
}
