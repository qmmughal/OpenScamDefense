import { useCallback, useEffect, useRef, useState, type KeyboardEvent } from "react";
import {
  analyzeAudioTranscript,
  analyzeCombined,
  analyzeEmail,
  analyzeImage,
  analyzeText,
  analyzeUrl,
  clearAllHistory,
  deleteHistoryItem,
  fetchHistory,
  fetchHistoryItem,
  fetchSystemInfo,
  type SystemInfoSnapshot,
} from "./api/client";
import { HistoryPanel } from "./components/HistoryPanel";
import {
  ConversationPanel,
  DocumentPanel,
  EducationPanel,
  FamilyProtectionPanel,
  LocalModelsPanel,
  RecoveryAssistantPanel,
  ThreatIntelPanel,
} from "./components/Phase10Panels";
import { RiskResultCard } from "./components/RiskResultCard";
import type { AnalysisResult, HistorySummaryItem } from "./types/analysis";

type ActiveTab =
  | "text"
  | "url"
  | "combined"
  | "email"
  | "image"
  | "audio"
  | "conversation"
  | "document"
  | "intel"
  | "models"
  | "family"
  | "recovery"
  | "education"
  | "history"
  | "settings";

const SAFE_EXAMPLES = [
  {
    label: "Example: Fake Bank SMS",
    tab: "text" as ActiveTab,
    text: "URGENT: Your bank account has been suspended due to unusual sign-in detected. Verify your identity immediately at https://secure-bank-check.xyz/verify",
    url: "",
    email: "",
    audio: "",
  },
  {
    label: "Example: Phishing Email (.eml)",
    tab: "email" as ActiveTab,
    text: "",
    url: "",
    email:
      'From: "PayPal Support" <alert@evil-mailer.xyz>\nReply-To: support@collect-creds.top\nSubject: Urgent: Account Restricted\nAuthentication-Results: spf=fail dkim=fail\nContent-Type: text/html\n\n<html><body><p>Confirm your account at <a href="https://paypa1-check.xyz/login">https://www.paypal.com/signin</a></p></body></html>',
    audio: "",
  },
  {
    label: "Example: Scam Phone Call",
    tab: "audio" as ActiveTab,
    text: "",
    url: "",
    email: "",
    audio:
      "Do not hang up, stay on the line. Withdraw cash and deposit the cash into a Bitcoin ATM to settle the warrant. If the bank asks, tell the bank teller it is for home renovation.",
  },
  {
    label: "Example: Lookalike Link",
    tab: "url" as ActiveTab,
    text: "",
    url: "https://paypa1-security-verify.xyz/signin",
    email: "",
    audio: "",
  },
  {
    label: "Example: Legitimate 2FA Notice",
    tab: "text" as ActiveTab,
    text: "Your one-time security code is 482910. Never share this code with anyone, including bank employees.",
    url: "",
    email: "",
    audio: "",
  },
];

const TABS = [
  ["text", "Check a Message"],
  ["url", "Check a Link (URL)"],
  ["email", "Check an Email"],
  ["image", "Scan Screenshot / QR"],
  ["audio", "Call / Voicemail"],
  ["conversation", "Conversation"],
  ["document", "Document"],
  ["combined", "Message + Link"],
  ["intel", "Threat Intel"],
  ["models", "Local Models"],
  ["family", "Family Mode"],
  ["recovery", "Recovery"],
  ["education", "Education"],
  ["history", "Saved History"],
  ["settings", "Privacy & Settings"],
] as const;

export function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>("text");
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const onTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const last = TABS.length - 1;
    let next: number | null = null;
    if (event.key === "ArrowRight") next = index === last ? 0 : index + 1;
    else if (event.key === "ArrowLeft") next = index === 0 ? last : index - 1;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = last;
    if (next === null) return;
    event.preventDefault();
    setActiveTab(TABS[next][0]);
    setErrorMsg(null);
    tabRefs.current[next]?.focus();
  };
  const [textInput, setTextInput] = useState("");
  const [urlInput, setUrlInput] = useState("");
  const [emailInput, setEmailInput] = useState("");
  const [audioInput, setAudioInput] = useState("");
  const [imageFile, setImageFile] = useState<File | null>(null);
  const [saveToHistory, setSaveToHistory] = useState(false);
  const [largeText, setLargeText] = useState(false);
  const [highContrast, setHighContrast] = useState(false);
  const [darkMode, setDarkMode] = useState(false);
  const [rtlLayout, setRtlLayout] = useState(false);
  const [isOffline, setIsOffline] = useState(
    typeof navigator !== "undefined" ? !navigator.onLine : false
  );

  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<AnalysisResult | null>(null);

  const [historyItems, setHistoryItems] = useState<HistorySummaryItem[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [systemInfo, setSystemInfo] = useState<SystemInfoSnapshot | null>(null);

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

  useEffect(() => {
    const onOnline = () => setIsOffline(false);
    const onOffline = () => setIsOffline(true);
    window.addEventListener("online", onOnline);
    window.addEventListener("offline", onOffline);
    return () => {
      window.removeEventListener("online", onOnline);
      window.removeEventListener("offline", onOffline);
    };
  }, []);

  useEffect(() => {
    void fetchSystemInfo()
      .then(setSystemInfo)
      .catch(() => {
        // Optional status banner stays hidden if API is offline on initial render
      });
  }, []);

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
      } else if (activeTab === "email") {
        if (!emailInput.trim()) {
          throw new Error("Please paste raw email source or headers/body (.eml) to check.");
        }
        res = await analyzeEmail(emailInput, saveToHistory);
      } else if (activeTab === "audio") {
        if (!audioInput.trim()) {
          throw new Error("Please paste a phone call or voicemail transcript to check.");
        }
        res = await analyzeAudioTranscript(audioInput, saveToHistory);
      } else if (activeTab === "image") {
        if (!imageFile) {
          throw new Error("Please choose a PNG, JPEG, or WEBP screenshot or QR code image.");
        }
        if (imageFile.size > 10 * 1024 * 1024) {
          throw new Error("Image file must be 10 MB or smaller.");
        }
        res = await analyzeImage(imageFile, saveToHistory);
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
      if (
        item.input_type === "text" ||
        item.input_type === "url" ||
        item.input_type === "combined" ||
        item.input_type === "email" ||
        item.input_type === "image" ||
        item.input_type === "audio"
      ) {
        setActiveTab(item.input_type);
      } else {
        setActiveTab("text");
      }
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

  const shellClasses = [
    "app-shell",
    largeText ? "large-text" : "",
    highContrast ? "high-contrast" : "",
    darkMode ? "dark-mode" : "",
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <div className={shellClasses} dir={rtlLayout ? "rtl" : "ltr"}>
      <a className="skip-link" href="#main-content">
        Skip to checker
      </a>

      <header className="site-header">
        <div className="container header-inner">
          <div>
            <h1>
              OpenScamDefense
              <span className="offline-badge">
                {isOffline ? "Offline" : "Local-First"}
              </span>
            </h1>
            <p className="tagline">
              Check suspicious messages, links, emails, calls, documents, and QR screenshots privately on your own device.
            </p>
          </div>
          <div className="a11y-controls">
            <button
              type="button"
              className="btn btn-secondary"
              aria-pressed={largeText}
              onClick={() => setLargeText((prev) => !prev)}
            >
              {largeText ? "Standard Text Size" : "Larger Text Size"}
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              aria-pressed={darkMode}
              onClick={() => setDarkMode((prev) => !prev)}
            >
              {darkMode ? "Light Mode" : "Dark Mode"}
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              aria-pressed={highContrast}
              onClick={() => setHighContrast((prev) => !prev)}
            >
              {highContrast ? "Standard Contrast" : "High Contrast"}
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              aria-pressed={rtlLayout}
              onClick={() => setRtlLayout((prev) => !prev)}
            >
              {rtlLayout ? "LTR" : "RTL"}
            </button>
          </div>
        </div>
        <div className="privacy-banner" role="note">
          <div className="container">
            <strong>Privacy Guarantee:</strong> No account required &bull; Zero tracking &bull;
            Links and QR codes are inspected offline and are <strong>never</strong> opened automatically.
          </div>
        </div>
      </header>

      <main id="main-content" className="container main-content" tabIndex={-1}>
        <nav className="tabs" role="tablist" aria-label="Check mode">
          {TABS.map(([id, label], index) => (
            <button
              key={id}
              ref={(el) => {
                tabRefs.current[index] = el;
              }}
              id={`tab-${id}`}
              type="button"
              role="tab"
              aria-selected={activeTab === id}
              aria-controls="main-content"
              tabIndex={activeTab === id ? 0 : -1}
              onKeyDown={(event) => onTabKeyDown(event, index)}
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

        {activeTab === "conversation" ? (
          <ConversationPanel />
        ) : activeTab === "document" ? (
          <DocumentPanel />
        ) : activeTab === "intel" ? (
          <ThreatIntelPanel />
        ) : activeTab === "models" ? (
          <LocalModelsPanel />
        ) : activeTab === "family" ? (
          <FamilyProtectionPanel />
        ) : activeTab === "recovery" ? (
          <RecoveryAssistantPanel />
        ) : activeTab === "education" ? (
          <EducationPanel />
        ) : activeTab === "settings" ? (
          <section className="panel">
            <h2>Privacy &amp; Accessibility Controls</h2>
            <ul>
              <li>Local history saving is <strong>opt-in</strong> and unchecked by default.</li>
              <li>Zero mandatory telemetry, accounts, or paid cloud AI APIs.</li>
              <li>Low risk results never guarantee safety; heuristic scores are uncalibrated.</li>
              <li>Use header toggles for Large Text, Dark Mode, High Contrast, and RTL layout.</li>
            </ul>
          </section>
        ) : activeTab !== "history" ? (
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
                      setEmailInput(ex.email);
                      setAudioInput(ex.audio);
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
                    Paste the suspicious text message, SMS, or chat message:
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

              {activeTab === "email" && (
                <div className="field">
                  <label htmlFor="email-input">
                    Paste full email source (.eml / headers + body) for offline spoofing and link checks:
                  </label>
                  <textarea
                    id="email-input"
                    rows={8}
                    value={emailInput}
                    onChange={(e) => setEmailInput(e.target.value)}
                    placeholder={'From: "Support" <alert@example.xyz>\nSubject: Account Notice\n\n...'}
                  />
                </div>
              )}

              {activeTab === "audio" && (
                <div className="field">
                  <label htmlFor="audio-input">
                    Paste what a caller or voicemail said (e.g. phone scam, Bitcoin ATM, bail demand):
                  </label>
                  <textarea
                    id="audio-input"
                    rows={6}
                    value={audioInput}
                    onChange={(e) => setAudioInput(e.target.value)}
                    placeholder="Example: Stay on the line and deposit cash into a Bitcoin ATM..."
                  />
                </div>
              )}

              {activeTab === "image" && (
                <div className="field">
                  <label htmlFor="image-input">
                    Choose a screenshot or QR code image (PNG, JPEG, or WEBP, max 10 MB):
                  </label>
                  <input
                    id="image-input"
                    type="file"
                    accept="image/png,image/jpeg,image/webp"
                    onChange={(e) => setImageFile(e.target.files?.[0] ?? null)}
                  />
                  {imageFile && (
                    <p className="muted">
                      Selected: <strong>{imageFile.name}</strong> ({Math.round(imageFile.size / 1024)} KB)
                    </p>
                  )}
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
                      setEmailInput("");
                      setAudioInput("");
                      setImageFile(null);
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

        {systemInfo && (
          <details className="panel">
            <summary>
              <strong>Local Engine &amp; Models Status</strong> ({systemInfo.detectors.length} detectors
              &middot; {systemInfo.models.length} registered models)
            </summary>
            <p className="muted">
              Active Detectors:{" "}
              {systemInfo.detectors.map((d) => `${d.name} v${d.version}`).join(", ")}
            </p>
            <p className="muted">
              Model Providers:{" "}
              {systemInfo.providers
                .map((p) => `${p.name} (${p.available ? "ready" : "unavailable"})`)
                .join(", ")}
            </p>
          </details>
        )}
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
