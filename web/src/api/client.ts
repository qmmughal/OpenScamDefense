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
