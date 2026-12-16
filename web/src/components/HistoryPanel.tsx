import type { HistorySummaryItem } from "../types/analysis";

interface HistoryPanelProps {
  items: HistorySummaryItem[];
  loading: boolean;
  onSelect: (analysisId: string) => void;
  onDelete: (analysisId: string) => void;
  onClearAll: () => void;
  onRefresh: () => void;
}

export function HistoryPanel({
  items,
  loading,
  onSelect,
  onDelete,
  onClearAll,
  onRefresh,
}: HistoryPanelProps) {
  return (
    <section className="panel" aria-label="Saved local analysis history">
      <div className="history-header">
        <div>
          <h2>Saved Local History (Opt-In Only)</h2>
          <p className="muted">
            Nothing is saved unless you check the opt-in box before checking a message or link.
          </p>
        </div>
        <div className="history-actions">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={onRefresh}
            disabled={loading}
          >
            Refresh
          </button>
          {items.length > 0 && (
            <button
              type="button"
              className="btn btn-danger"
              onClick={onClearAll}
              disabled={loading}
            >
              Delete All History
            </button>
          )}
        </div>
      </div>

      {loading && <p>Loading local history...</p>}

      {!loading && items.length === 0 && (
        <p className="muted">No saved analyses found on this device.</p>
      )}

      {!loading && items.length > 0 && (
        <ul className="history-list">
          {items.map((item) => (
            <li key={item.analysis_id} className="history-item">
              <div className="history-item-main">
                <span className={`risk-badge badge-${item.risk_category}`}>
                  {item.risk_category.toUpperCase()} ({item.risk_score})
                </span>
                <span className="history-preview">{item.input_preview}</span>
                <span className="history-meta">
                  {item.input_type.toUpperCase()} &middot;{" "}
                  {new Date(item.analyzed_at).toLocaleString()}
                </span>
              </div>
              <div className="history-item-buttons">
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => onSelect(item.analysis_id)}
                >
                  View Report
                </button>
                <button
                  type="button"
                  className="btn btn-danger"
                  onClick={() => onDelete(item.analysis_id)}
                  aria-label={`Delete analysis ${item.analysis_id}`}
                >
                  Delete
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
