import type { AnalysisResult, ClientOptions } from "./types.js";

export class OpenScamDefenseError extends Error {
  readonly statusCode: number;

  constructor(statusCode: number, message: string) {
    super(`OpenScamDefense HTTP ${statusCode}: ${message}`);
    this.statusCode = statusCode;
  }
}

export class OpenScamDefenseClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options: ClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? "http://127.0.0.1:8000").replace(/\/+$/, "");
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
  }

  private async requestJson<T>(path: string, init?: RequestInit): Promise<T> {
    const resp = await this.fetchImpl(`${this.baseUrl}${path}`, init);
    if (!resp.ok) {
      let msg = resp.statusText;
      try {
        const body = (await resp.json()) as { detail?: string };
        if (body.detail) msg = body.detail;
      } catch {
        // ignore non-JSON
      }
      throw new OpenScamDefenseError(resp.status, msg);
    }
    return (await resp.json()) as T;
  }

  async health(): Promise<{ status: string; version: string; mode: string }> {
    return this.requestJson("/health");
  }

  async analyzeText(
    text: string,
    options: { languageHint?: string; saveToHistory?: boolean } = {}
  ): Promise<AnalysisResult> {
    return this.requestJson<AnalysisResult>("/api/v1/analyze/text", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text,
        language_hint: options.languageHint ?? null,
        save_to_history: options.saveToHistory ?? false,
      }),
    });
  }

  async analyzeUrl(url: string, saveToHistory = false): Promise<AnalysisResult> {
    return this.requestJson<AnalysisResult>("/api/v1/analyze/url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, save_to_history: saveToHistory }),
    });
  }

  async analyzeEmail(rawEmail: string, saveToHistory = false): Promise<AnalysisResult> {
    return this.requestJson<AnalysisResult>("/api/v1/analyze/email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ raw_email: rawEmail, save_to_history: saveToHistory }),
    });
  }
}
