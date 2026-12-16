import { useCallback, useEffect, useState } from "react";
import {
  analyzeCombined,
  analyzeText,
  analyzeUrl,
  clearAllHistory,
  deleteHistoryItem,
  fetchHistory,
  fetchHistoryItem,
} from "./api/client";
import { HistoryPanel } from "./components/HistoryPanel";
import { RiskResultCard } from "./components/RiskResultCard";
import type { AnalysisResult, HistorySummaryItem } from "./types/analysis";

type ActiveTab = "text" | "url" | "combined" | "history";

const SAFE_EXAMPLES = [
  {
    label: "Example: Fake Bank SMS",
    tab: "text" as ActiveTab,
    text: "URGENT: Your bank account has been suspended due to unusual sign-in detected. Verify your identity immediately at https://secure-bank-check.xyz/verify",
    url: "",
  },
  {
    label: "Example: Fake Job Offer",
    tab: "text" as ActiveTab,
    text: "Hi, I am a recruiter on WhatsApp. Earn $250 per day doing simple tasks rating apps from home! Message us on Telegram.",
    url: "",
  },
  {
    label: "Example: Lookalike Link",
    tab: "url" as ActiveTab,
    text: "",
    url: "https://paypa1-security-verify.xyz/signin",
  },
  {
    label: "Example: Legitimate 2FA Notice",
    tab: "text" as ActiveTab,
    text: "Your one-time security code is 482910. Never share this code with anyone, including bank employees.",
    url: "",
  },
];

export function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>("text");
  const [textInput, setTextInput] = useState("");
  const [urlInput, setUrlInput] = useState("");
  const [saveToHistory, setSaveToHistory] = useState(false);
  const [largeText, setLargeText] = useState(false);

  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<AnalysisResult | null>(null);

  const [historyItems, setHistoryItems] = useState<HistorySummaryItem[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);

  const loadHistory = useCallback(async () => {
    setHistoryLoading(true);
    try {
      const items = await fetchHistory();
      setHistoryItems(items);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Could not load history.");
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  useEffect(() => {
    if (activeTab === "history") {
      void loadHistory();
    }
  }, [activeTab, loadHistory]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setLoading(true);
    try {
      let res: AnalysisResult;
      if (activeTab === "text") {
        if (!textInput.trim()) {
          throw new Error("Please paste a message or email to check.");
        }
        res = await analyzeText(textInput, saveToHistory);
      } else if (activeTab === "url") {
        if (!urlInput.trim()) {
          throw new Error("Please paste a web link (URL) to check.");
        }
        res = await analyzeUrl(urlInput, saveToHistory);
      } else {
        if (!textInput.trim() && !urlInput.trim()) {
          throw new Error("Please enter a message, a link, or both.");
        }
        res = await analyzeCombined(textInput, urlInput, saveToHistory);
      }
      setResult(res);
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? err.message
          : "Analysis failed. Make sure the local OpenScamDefense API is running."
      );
    } finally {
      setLoading(false);
    }
  }

  async function handleSelectHistory(analysisId: string) {
    setErrorMsg(null);
    setLoading(true);
    try {
      const item = await fetchHistoryItem(analysisId);
      setResult(item);
      setActiveTab(item.input_type);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to load saved report.");
    } finally {
      setLoading(false);
    }
  }

  async function handleDeleteHistory(analysisId: string) {
    try {
      await deleteHistoryItem(analysisId);
      setHistoryItems((prev) => prev.filter((item) => item.analysis_id !== analysisId));
      if (result?.analysis_id === analysisId) {
        setResult(null);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to delete history item.");
    }
  }

  async function handleClearHistory() {
    if (!window.confirm("Delete ALL locally saved analysis history? This cannot be undone.")) {
      return;
    }
    try {
      await clearAllHistory();
      setHistoryItems([]);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to clear history.");
    }
  }

  return (
    <div className={largeText ? "app-shell large-text" : "app-shell"}>
      <a className="skip-link" href="#main-content">
        Skip to checker
      </a>

      <header className="site-header">
        <div className="container header-inner">
          <div>
            <h1>OpenScamDefense</h1>
            <p className="tagline">
              Check suspicious messages and links privately on your own device.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-secondary"
            aria-pressed={largeText}
            onClick={() => setLargeText((prev) => !prev)}
          >
            {largeText ? "Standard Text Size" : "Larger Text Size"}
          </button>
        </div>
        <div className="privacy-banner" role="note">
          <div className="container">
            <strong>Privacy Guarantee:</strong> No account required &bull; Zero tracking &bull;
            Links are inspected offline and are <strong>never</strong> opened automatically.
          </div>
        </div>
      </header>

      <main id="main-content" className="container main-content">
        <nav className="tabs" role="tablist" aria-label="Check mode">
          {(
            [
              ["text", "Check a Message"],
              ["url", "Check a Link (URL)"],
              ["combined", "Check Message + Link"],
              ["history", "Saved History"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={activeTab === id}
              className={activeTab === id ? "tab active" : "tab"}
              onClick={() => {
                setActiveTab(id);
                setErrorMsg(null);
              }}
            >
              {label}
            </button>
          ))}
        </nav>

        {activeTab !== "history" ? (
          <section className="panel">
            <div className="examples-bar">
              <span className="muted">Try a safe synthetic example:</span>
              <div className="example-buttons">
                {SAFE_EXAMPLES.map((ex) => (
                  <button
                    key={ex.label}
                    type="button"
                    className="btn btn-chip"
                    onClick={() => {
                      setActiveTab(ex.tab);
                      setTextInput(ex.text);
                      setUrlInput(ex.url);
                      setResult(null);
                      setErrorMsg(null);
                    }}
                  >
                    {ex.label}
                  </button>
                ))}
              </div>
            </div>

            <form onSubmit={handleSubmit} className="checker-form">
              {(activeTab === "text" || activeTab === "combined") && (
                <div className="field">
                  <label htmlFor="message-input">
                    Paste the suspicious text message, email, or chat message:
                  </label>
                  <textarea
                    id="message-input"
                    rows={6}
                    value={textInput}
                    onChange={(e) => setTextInput(e.target.value)}
                    placeholder="Example: Urgent notice about your package or bank account..."
                  />
                </div>
              )}

              {(activeTab === "url" || activeTab === "combined") && (
                <div className="field">
                  <label htmlFor="url-input">
                    Paste the suspicious website link (it will NOT be opened):
                  </label>
                  <input
                    id="url-input"
                    type="text"
                    value={urlInput}
                    onChange={(e) => setUrlInput(e.target.value)}
                    placeholder="https://example-login-check.xyz"
                    autoComplete="off"
                    spellCheck={false}
                  />
                </div>
              )}

              <div className="form-footer">
                <label className="checkbox-label">
                  <input
                    type="checkbox"
                    checked={saveToHistory}
                    onChange={(e) => setSaveToHistory(e.target.checked)}
                  />
                  <span>
                    Save this check to my local device history (optional; unchecked by default)
                  </span>
                </label>

                <div className="submit-row">
                  <button type="submit" className="btn btn-primary" disabled={loading}>
                    {loading ? "Checking..." : "Check Risk Now"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => {
                      setTextInput("");
                      setUrlInput("");
                      setResult(null);
                      setErrorMsg(null);
                    }}
                  >
                    Clear
                  </button>
                </div>
              </div>
            </form>
          </section>
        ) : (
          <HistoryPanel
            items={historyItems}
            loading={historyLoading}
            onSelect={handleSelectHistory}
            onDelete={handleDeleteHistory}
            onClearAll={handleClearHistory}
            onRefresh={loadHistory}
          />
        )}

        {errorMsg && (
          <div className="error-banner" role="alert">
            <strong>Notice:</strong> {errorMsg}
          </div>
        )}

        {result && <RiskResultCard result={result} />}
      </main>

      <footer className="site-footer">
        <div className="container">
          OpenScamDefense (Apache-2.0) &bull; Local-first defensive analysis &bull; Always verify
          unexpected requests directly through official websites or phone numbers.
        </div>
      </footer>
    </div>
  );
}

export default App;
