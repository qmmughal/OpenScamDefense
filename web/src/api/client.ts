import type { AnalysisResult, HistorySummaryItem } from "../types/analysis";

const API_BASE =
  (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/+$/, "") ||
  "http://127.0.0.1:8000";

async function handleResponse<T>(resp: Response): Promise<T> {
  if (!resp.ok) {
    let message = `Request failed (${resp.status})`;
    try {
      const data = (await resp.json()) as { detail?: string };
      if (data.detail) {
        message = data.detail;
      }
    } catch {
      // ignore non-JSON body
    }
    throw new Error(message);
  }
  return (await resp.json()) as T;
}

export async function analyzeText(
  text: string,
  saveToHistory: boolean
): Promise<AnalysisResult> {
  const resp = await fetch(`${API_BASE}/api/v1/analyze/text`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text, save_to_history: saveToHistory }),
  });
  return handleResponse<AnalysisResult>(resp);
}

export async function analyzeUrl(
  url: string,
  saveToHistory: boolean
): Promise<AnalysisResult> {
  const resp = await fetch(`${API_BASE}/api/v1/analyze/url`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url, save_to_history: saveToHistory }),
  });
  return handleResponse<AnalysisResult>(resp);
}

export async function analyzeCombined(
  text: string,
  url: string,
  saveToHistory: boolean
): Promise<AnalysisResult> {
  const resp = await fetch(`${API_BASE}/api/v1/analyze`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      text: text.trim() || null,
      url: url.trim() || null,
      save_to_history: saveToHistory,
    }),
  });
  return handleResponse<AnalysisResult>(resp);
}

export async function analyzeEmail(
  rawEmail: string,
  saveToHistory: boolean
): Promise<AnalysisResult> {
  const resp = await fetch(`${API_BASE}/api/v1/analyze/email`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      raw_email: rawEmail,
      save_to_history: saveToHistory,
    }),
  });
  return handleResponse<AnalysisResult>(resp);
}

export async function analyzeImage(
  file: File,
  saveToHistory: boolean
): Promise<AnalysisResult> {
  const form = new FormData();
  form.append("file", file);
  form.append("save_to_history", String(saveToHistory));
  const resp = await fetch(`${API_BASE}/api/v1/analyze/image`, {
    method: "POST",
    body: form,
  });
  return handleResponse<AnalysisResult>(resp);
}

export async function fetchHistory(): Promise<HistorySummaryItem[]> {
  const resp = await fetch(`${API_BASE}/api/v1/history`);
  return handleResponse<HistorySummaryItem[]>(resp);
}

export async function fetchHistoryItem(analysisId: string): Promise<AnalysisResult> {
  const resp = await fetch(`${API_BASE}/api/v1/history/${encodeURIComponent(analysisId)}`);
  return handleResponse<AnalysisResult>(resp);
}

export async function deleteHistoryItem(analysisId: string): Promise<void> {
  const resp = await fetch(`${API_BASE}/api/v1/history/${encodeURIComponent(analysisId)}`, {
    method: "DELETE",
  });
  await handleResponse<{ deleted: boolean }>(resp);
}

export async function clearAllHistory(): Promise<void> {
  const resp = await fetch(`${API_BASE}/api/v1/history`, {
    method: "DELETE",
  });
  await handleResponse<{ cleared: boolean }>(resp);
}

export async function analyzeAudioTranscript(
  transcript: string,
  saveToHistory: boolean
): Promise<AnalysisResult> {
  const resp = await fetch(`${API_BASE}/api/v1/analyze/audio-transcript`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ transcript, save_to_history: saveToHistory }),
  });
  return handleResponse<AnalysisResult>(resp);
}

export interface SystemInfoSnapshot {
  detectors: Array<{ name: string; version: string; supported_inputs: string[] }>;
  providers: Array<{ name: string; available: boolean; enabled: boolean; active_model?: string | null; details: string }>;
  models: Array<{ model_id: string; name: string; version: string; license: string; languages: string[] }>;
}

export async function fetchSystemInfo(): Promise<SystemInfoSnapshot> {
  const [detResp, provResp, modResp] = await Promise.all([
    fetch(`${API_BASE}/api/v1/detectors`),
    fetch(`${API_BASE}/api/v1/providers`),
    fetch(`${API_BASE}/api/v1/models`),
  ]);
  return {
    detectors: await handleResponse(detResp),
    providers: await handleResponse(provResp),
    models: await handleResponse(modResp),
  };
}

export interface ConversationResult {
  conversation_id: string;
  message_count: number;
  detected_channel: string;
  risk_category: string;
  risk_score: number;
  summary: string;
  detected_patterns: Array<{ title: string; severity: string; explanation: string }>;
  recommended_actions: string[];
}

export async function analyzeConversation(
  conversationText: string,
  saveToHistory = false
): Promise<ConversationResult> {
  const resp = await fetch(`${API_BASE}/api/v1/analyze/conversation`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ conversation_text: conversationText, save_to_history: saveToHistory }),
  });
  return handleResponse<ConversationResult>(resp);
}

export interface DocumentResult {
  analysis_id: string;
  file_type: string;
  risk_category: string;
  risk_score: number;
  summary: string;
  indicators: Array<{ title: string; severity: string; explanation: string }>;
  recommended_actions: string[];
}

export async function analyzeDocument(file: File): Promise<DocumentResult> {
  const form = new FormData();
  form.append("file", file);
  const resp = await fetch(`${API_BASE}/api/v1/analyze/document`, {
    method: "POST",
    body: form,
  });
  return handleResponse<DocumentResult>(resp);
}

export async function lookupIntel(
  value: string
): Promise<{ count: number; matches: Array<{ indicator_id: string; indicator_type: string; value: string; confidence: number }> }> {
  const resp = await fetch(`${API_BASE}/api/v1/intel/lookup?value=${encodeURIComponent(value)}`);
  return handleResponse(resp);
}

export async function listCountries(): Promise<{
  count: number;
  countries: Array<{ country_code: string; country_name: string; languages: string[]; rule_count: number }>;
}> {
  const resp = await fetch(`${API_BASE}/api/v1/countries`);
  return handleResponse(resp);
}

export interface HardwareProfileSnapshot {
  cpu_count: number;
  total_ram_gb: number;
  available_ram_gb: number;
  free_disk_gb: number;
  accelerator: string;
  recommended_profile: string;
  installed_runtimes: Record<string, boolean>;
}

export async function fetchHardwareProfile(): Promise<HardwareProfileSnapshot> {
  const resp = await fetch(`${API_BASE}/api/v1/models/hardware`);
  return handleResponse<HardwareProfileSnapshot>(resp);
}

export interface ModelProfilesResponse {
  recommended_profile: string;
  profiles: Array<{ profile: string; title: string; max_ram_budget_gb: number; enabled_capabilities: string[] }>;
}

export async function fetchModelProfiles(): Promise<ModelProfilesResponse> {
  const resp = await fetch(`${API_BASE}/api/v1/models/profiles`);
  return handleResponse<ModelProfilesResponse>(resp);
}

export interface FamilySimplifiedResult {
  analysis_id: string;
  risk_category: string;
  headline: string;
  plain_summary: string;
  simple_reasons: string[];
  emergency_steps: string[];
  speech_text: string;
  disclaimer: string;
}

export async function simplifyForFamily(payload: {
  text?: string;
  url?: string;
}): Promise<FamilySimplifiedResult> {
  const resp = await fetch(`${API_BASE}/api/v1/family/simplify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return handleResponse<FamilySimplifiedResult>(resp);
}

export interface RecoveryPlanResult {
  incident_id: string;
  scenario: string;
  country_code?: string | null;
  immediate_actions: string[];
  account_and_bank_steps: string[];
  evidence_preservation_steps: string[];
  reporting_resources: Array<{ name: string; contact: string; url: string }>;
  fund_recovery_disclaimer: string;
  markdown_summary: string;
}

export async function generateRecoveryPlan(
  scenario: string,
  countryCode?: string,
  notes = ""
): Promise<RecoveryPlanResult> {
  const resp = await fetch(`${API_BASE}/api/v1/recovery/plan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ scenario, country_code: countryCode || null, notes }),
  });
  return handleResponse<RecoveryPlanResult>(resp);
}

export interface EducationModuleItem {
  exercise_id: string;
  track: string;
  title: string;
  prompt_excerpt: string;
  options: string[];
}

export interface EducationProgressSnapshot {
  completed: number;
  correct_count: number;
}

export async function fetchEducationModules(track = "all"): Promise<{
  count: number;
  modules: EducationModuleItem[];
  progress: EducationProgressSnapshot;
}> {
  const resp = await fetch(`${API_BASE}/api/v1/education/modules?track=${encodeURIComponent(track)}`);
  return handleResponse(resp);
}

export async function gradeEducationAnswer(
  exerciseId: string,
  selectedIndex: number
): Promise<{
  exercise_id: string;
  correct: boolean;
  correct_index: number;
  explanation: string;
  progress: EducationProgressSnapshot;
}> {
  const resp = await fetch(`${API_BASE}/api/v1/education/grade`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ exercise_id: exerciseId, selected_index: selectedIndex }),
  });
  return handleResponse(resp);
}
