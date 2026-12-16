import type { AnalysisResult, RiskCategory } from "../types/analysis";
import { exportAsJson, exportAsText } from "../utils/exportReport";

interface RiskResultCardProps {
  result: AnalysisResult;
}

const RISK_LABELS: Record<RiskCategory, { headline: string; badge: string }> = {
  low: {
    headline: "Low Risk Signals Found (Still Verify Independently)",
    badge: "LOW RISK",
  },
  moderate: {
    headline: "Moderate Risk — Treat With Caution",
    badge: "MODERATE RISK",
  },
  high: {
    headline: "High Risk — Strong Scam or Phishing Signs",
    badge: "HIGH RISK",
  },
  critical: {
    headline: "Critical Risk — Likely Scam or Dangerous Link",
    badge: "CRITICAL RISK",
  },
};

export function RiskResultCard({ result }: RiskResultCardProps) {
  const riskMeta = RISK_LABELS[result.risk_category];

  return (
    <section
      className={`result-card risk-${result.risk_category}`}
      aria-live="polite"
      aria-label="Scam assessment result"
    >
      <div className="result-header">
        <div>
          <span className={`risk-badge badge-${result.risk_category}`}>
            {riskMeta.badge}
          </span>
          <h2>{riskMeta.headline}</h2>
          <p className="result-summary">{result.summary}</p>
        </div>

        <div className="score-box" aria-label="Heuristic risk index">
          <div className="score-number">{result.risk_score}</div>
          <div className="score-caption">out of 100 (uncalibrated index)</div>
        </div>
      </div>

      <div className="actions-panel">
        <h3>What You Should Do Now</h3>
        <ol className="actions-list">
          {result.recommended_actions.map((action, idx) => (
            <li key={idx}>{action}</li>
          ))}
        </ol>
      </div>

      <div className="indicators-panel">
        <h3>Why This May Be Suspicious</h3>
        {result.indicators.length === 0 ? (
          <p className="muted">
            No known scam indicators were triggered by the offline rule engine.
          </p>
        ) : (
          <ul className="indicator-list">
            {result.indicators.map((ind) => {
              const relatedEvidence = result.supporting_evidence.filter(
                (ev) => ev.indicator_id === ind.id
              );
              return (
                <li key={`${ind.detector}-${ind.id}`} className="indicator-item">
                  <div className="indicator-top">
                    <span className={`severity-tag sev-${ind.severity}`}>
                      {ind.severity.toUpperCase()}
                    </span>
                    <strong>{ind.title}</strong>
                  </div>
                  <p>{ind.explanation}</p>
                  {relatedEvidence.length > 0 && (
                    <div className="evidence-list">
                      {relatedEvidence.map((ev, i) => (
                        <div key={i} className="evidence-snippet">
                          <span>Matched text/link: </span>
                          <code>{ev.snippet}</code>
                        </div>
                      ))}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </div>

      <div className="uncertainty-panel">
        <h3>
          Assessment Uncertainty:{" "}
          <span className="uncertainty-level">
            {result.uncertainty.level.toUpperCase()}
          </span>
        </h3>
        <ul>
          {result.uncertainty.reasons.map((reason, idx) => (
            <li key={idx}>{reason}</li>
          ))}
        </ul>
      </div>

      <details className="technical-details">
        <summary>Technical Metadata &amp; Limitations</summary>
        <p>
          <strong>Analysis ID:</strong> <code>{result.analysis_id}</code> |{" "}
          <strong>Processed in:</strong> {result.processing_time_ms} ms
        </p>
        <p>
          <strong>Score Meaning:</strong> {result.score_interpretation}
        </p>
        <p>
          <strong>Detectors:</strong>{" "}
          {Object.entries(result.detector_versions)
            .map(([name, ver]) => `${name} (${ver})`)
            .join(", ")}
        </p>
        <ul>
          {result.limitations.map((lim, idx) => (
            <li key={idx}>{lim}</li>
          ))}
        </ul>
      </details>

      <div className="export-row">
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => exportAsText(result)}
        >
          Export Plain-Text Report (.txt)
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => exportAsJson(result)}
        >
          Export Full JSON (.json)
        </button>
      </div>
    </section>
  );
}
