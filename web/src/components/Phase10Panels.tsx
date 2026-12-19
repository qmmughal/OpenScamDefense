import { useEffect, useState } from "react";
import {
  analyzeConversation,
  analyzeDocument,
  fetchEducationModules,
  fetchHardwareProfile,
  fetchModelProfiles,
  generateRecoveryPlan,
  gradeEducationAnswer,
  listCountries,
  lookupIntel,
  simplifyForFamily,
  type ConversationResult,
  type DocumentResult,
  type EducationModuleItem,
  type EducationProgressSnapshot,
  type FamilySimplifiedResult,
  type HardwareProfileSnapshot,
  type ModelProfilesResponse,
  type RecoveryPlanResult,
} from "../api/client";

function speakText(text: string) {
  if (typeof window !== "undefined" && "speechSynthesis" in window) {
    window.speechSynthesis.cancel();
    const utter = new SpeechSynthesisUtterance(text);
    window.speechSynthesis.speak(utter);
  }
}

export function ConversationPanel() {
  const [text, setText] = useState("");
  const [res, setRes] = useState<ConversationResult | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    setBusy(true);
    try {
      setRes(await analyzeConversation(text, false));
    } catch (error) {
      setErr(error instanceof Error ? error.message : "Conversation check failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel">
      <h2>Conversation Timeline Analyzer</h2>
      <form onSubmit={onSubmit} className="checker-form">
        <label htmlFor="conv-input">Paste a multi-message chat (WhatsApp, Telegram, SMS, or email thread):</label>
        <textarea
          id="conv-input"
          rows={7}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder={"Sender: Keep this secret from your bank.\nSender: Buy a gift card for the emergency fee."}
        />
        <button type="submit" className="btn btn-primary" disabled={busy}>
          {busy ? "Analyzing..." : "Analyze Conversation"}
        </button>
      </form>
      {err && <p role="alert">{err}</p>}
      {res && (
        <div className="panel" aria-live="polite">
          <h3>{res.risk_category.toUpperCase()} ({res.risk_score}/100) &middot; {res.message_count} messages</h3>
          <p>{res.summary}</p>
          <ul>{res.detected_patterns.map((p, idx) => <li key={idx}><strong>{p.title}</strong>: {p.explanation}</li>)}</ul>
        </div>
      )}
    </section>
  );
}

export function DocumentPanel() {
  const [file, setFile] = useState<File | null>(null);
  const [res, setRes] = useState<DocumentResult | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!file) return;
    setErr(null);
    setBusy(true);
    try {
      setRes(await analyzeDocument(file));
    } catch (error) {
      setErr(error instanceof Error ? error.message : "Document inspection failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel">
      <h2>Isolated Document Inspector (PDF / DOCX / XLSX)</h2>
      <p className="muted">Macros, JavaScript, and embedded attachments are inspected statically and are never executed.</p>
      <form onSubmit={onSubmit} className="checker-form">
        <label htmlFor="doc-input">Select a document (max 15 MB):</label>
        <input id="doc-input" type="file" accept=".pdf,.docx,.xlsx" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        <button type="submit" className="btn btn-primary" disabled={busy || !file}>
          {busy ? "Inspecting..." : "Inspect Document"}
        </button>
      </form>
      {err && <p role="alert">{err}</p>}
      {res && (
        <div className="panel" aria-live="polite">
          <h3>{res.risk_category.toUpperCase()} ({res.risk_score}/100) &middot; {res.file_type}</h3>
          <p>{res.summary}</p>
          <ul>{res.indicators.map((ind, idx) => <li key={idx}><strong>{ind.title}</strong>: {ind.explanation}</li>)}</ul>
        </div>
      )}
    </section>
  );
}

export function ThreatIntelPanel() {
  const [query, setQuery] = useState("");
  const [hits, setHits] = useState<Array<{ indicator_id: string; indicator_type: string; value: string; confidence: number }> | null>(null);
  const [countries, setCountries] = useState<Array<{ country_code: string; country_name: string; rule_count: number }>>([]);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    void listCountries().then((d) => setCountries(d.countries)).catch(() => undefined);
  }, []);

  async function onLookup(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    try {
      const resp = await lookupIntel(query);
      setHits(resp.matches);
    } catch (error) {
      setErr(error instanceof Error ? error.message : "Offline intel lookup failed.");
    }
  }

  return (
    <section className="panel">
      <h2>Local Threat Intelligence &amp; Country Packs</h2>
      <form onSubmit={onLookup} className="checker-form">
        <label htmlFor="intel-input">Check domain, URL, or message locally (offline database):</label>
        <input id="intel-input" type="text" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="example-phish.xyz" />
        <button type="submit" className="btn btn-primary">Lookup Offline</button>
      </form>
      {err && <p role="alert">{err}</p>}
      {hits && <p>{hits.length} local indicator match(es) found.</p>}
      <p className="muted">Loaded Regional Packs ({countries.length}): {countries.map((c) => `${c.country_code} (${c.country_name})`).join(", ")}</p>
    </section>
  );
}

export function LocalModelsPanel() {
  const [hw, setHw] = useState<HardwareProfileSnapshot | null>(null);
  const [profiles, setProfiles] = useState<ModelProfilesResponse | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([fetchHardwareProfile(), fetchModelProfiles()])
      .then(([h, p]) => {
        setHw(h);
        setProfiles(p);
      })
      .catch((error) => setErr(error instanceof Error ? error.message : "Could not load local hardware info."));
  }, []);

  return (
    <section className="panel">
      <h2>Local AI Model Manager</h2>
      {err && <p role="alert">{err}</p>}
      {hw && (
        <p>
          <strong>Detected Hardware:</strong> {hw.cpu_count} CPU &middot; {hw.available_ram_gb}/{hw.total_ram_gb} GB RAM &middot; {hw.free_disk_gb} GB free disk &middot; Accelerator: <code>{hw.accelerator}</code> &middot; Recommended Profile: <strong>{hw.recommended_profile.toUpperCase()}</strong>
        </p>
      )}
      {profiles && (
        <ul>
          {profiles.profiles.map((p) => (
            <li key={p.profile}>
              <strong>{p.title}</strong> (budget &le; {p.max_ram_budget_gb} GB): {p.enabled_capabilities.join("; ")}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export function FamilyProtectionPanel() {
  const [text, setText] = useState("");
  const [res, setRes] = useState<FamilySimplifiedResult | null>(null);
  const [err, setErr] = useState<string | null>(null);

  async function onCheck(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    try {
      setRes(await simplifyForFamily({ text }));
    } catch (error) {
      setErr(error instanceof Error ? error.message : "Family check failed.");
    }
  }

  return (
    <section className="panel">
      <h2>Family Protection Mode (Plain Language &amp; Voice)</h2>
      <p className="muted">Zero hidden surveillance, zero location tracking. Voluntary helper summaries only.</p>
      <form onSubmit={onCheck} className="checker-form">
        <label htmlFor="family-input">Paste a confusing message or link for a simple explanation:</label>
        <textarea id="family-input" rows={4} value={text} onChange={(e) => setText(e.target.value)} />
        <button type="submit" className="btn btn-primary">Explain Simply</button>
      </form>
      {err && <p role="alert">{err}</p>}
      {res && (
        <div className="panel" aria-live="polite">
          <h3>{res.headline}</h3>
          <p>{res.plain_summary}</p>
          <ul>{res.emergency_steps.map((s) => <li key={s}>{s}</li>)}</ul>
          <button type="button" className="btn btn-secondary" onClick={() => speakText(res.speech_text)}>
            Read Warning Aloud
          </button>
          <p className="muted">{res.disclaimer}</p>
        </div>
      )}
    </section>
  );
}

const SCENARIOS = [
  ["shared_password", "Shared a password"],
  ["shared_otp", "Shared an OTP / verification code"],
  ["sent_money", "Sent money or wire transfer"],
  ["shared_identity_docs", "Shared ID / passport scan"],
  ["installed_remote_access", "Installed AnyDesk / TeamViewer"],
  ["clicked_suspicious_link", "Clicked a suspicious link"],
  ["downloaded_suspicious_file", "Downloaded a suspicious file"],
  ["cryptocurrency_fraud", "Cryptocurrency / wallet scam"],
] as const;

export function RecoveryAssistantPanel() {
  const [scenario, setScenario] = useState("shared_otp");
  const [country, setCountry] = useState("US");
  const [plan, setPlan] = useState<RecoveryPlanResult | null>(null);
  const [err, setErr] = useState<string | null>(null);

  async function onGenerate(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    try {
      setPlan(await generateRecoveryPlan(scenario, country));
    } catch (error) {
      setErr(error instanceof Error ? error.message : "Could not generate recovery checklist.");
    }
  }

  return (
    <section className="panel">
      <h2>Guided Scam Recovery Assistant</h2>
      <p className="muted">Never paste passwords, OTP codes, or wallet recovery phrases here.</p>
      <form onSubmit={onGenerate} className="checker-form">
        <label htmlFor="rec-scenario">What happened?</label>
        <select id="rec-scenario" value={scenario} onChange={(e) => setScenario(e.target.value)}>
          {SCENARIOS.map(([val, label]) => <option key={val} value={val}>{label}</option>)}
        </select>
        <label htmlFor="rec-country">Country code for official reporting contacts:</label>
        <input id="rec-country" type="text" value={country} onChange={(e) => setCountry(e.target.value.toUpperCase())} maxLength={4} />
        <button type="submit" className="btn btn-primary">Show Recovery Steps</button>
      </form>
      {err && <p role="alert">{err}</p>}
      {plan && (
        <div className="panel" aria-live="polite">
          <h3>Immediate Steps</h3>
          <ol>{plan.immediate_actions.map((s) => <li key={s}>{s}</li>)}</ol>
          {plan.reporting_resources.length > 0 && (
            <>
              <h3>Verified Reporting Resources ({plan.country_code})</h3>
              <ul>{plan.reporting_resources.map((r) => <li key={r.name}><strong>{r.name}</strong>: {r.contact}</li>)}</ul>
            </>
          )}
          <p className="muted">{plan.fund_recovery_disclaimer}</p>
        </div>
      )}
    </section>
  );
}

export function EducationPanel() {
  const [modules, setModules] = useState<EducationModuleItem[]>([]);
  const [progress, setProgress] = useState<EducationProgressSnapshot | null>(null);
  const [feedback, setFeedback] = useState<Record<string, { correct: boolean; explanation: string }>>({});

  useEffect(() => {
    void fetchEducationModules("all").then((res) => {
      setModules(res.modules);
      setProgress(res.progress);
    }).catch(() => undefined);
  }, []);

  async function answer(exId: string, idx: number) {
    try {
      const graded = await gradeEducationAnswer(exId, idx);
      setFeedback((prev) => ({ ...prev, [exId]: { correct: graded.correct, explanation: graded.explanation } }));
      setProgress(graded.progress);
    } catch {
      // ignore transient error
    }
  }

  return (
    <section className="panel">
      <h2>Scam Awareness Practice (Local Progress Only)</h2>
      {progress && <p className="muted">Completed: {progress.completed} &middot; Correct: {progress.correct_count}</p>}
      {modules.map((m) => (
        <article key={m.exercise_id} className="panel">
          <h3>[{m.track.toUpperCase()}] {m.title}</h3>
          <p>{m.prompt_excerpt}</p>
          <div className="example-buttons">
            {m.options.map((opt, idx) => (
              <button key={idx} type="button" className="btn btn-chip" onClick={() => void answer(m.exercise_id, idx)}>
                {opt}
              </button>
            ))}
          </div>
          {feedback[m.exercise_id] && (
            <p aria-live="polite">
              <strong>{feedback[m.exercise_id].correct ? "Correct:" : "Review:"}</strong>{" "}
              {feedback[m.exercise_id].explanation}
            </p>
          )}
        </article>
      ))}
    </section>
  );
}
