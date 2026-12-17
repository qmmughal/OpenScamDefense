import type {
  AnalysisResult,
  ClientOptions,
  GuardToolDecision,
  RequestOptions,
} from "./types.js";

export class OpenScamDefenseError extends Error {
  readonly statusCode: number;

  constructor(statusCode: number, message: string) {
    super(`OpenScamDefense HTTP ${statusCode}: ${message}`);
    this.statusCode = statusCode;
  }
}

export class OpenScamDefenseClient {
  private readonly baseUrl: string;
  private readonly apiKey?: string;
  private readonly bearerToken?: string;
  private readonly clientVersion: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(options: ClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? "http://127.0.0.1:8000").replace(/\/+$/, "");
    this.apiKey = options.apiKey;
    this.bearerToken = options.bearerToken;
    this.clientVersion = options.clientVersion ?? "0.9.0";
    this.timeoutMs = options.timeoutMs ?? 15000;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
  }

  private async requestJson<T>(
    path: string,
    init: RequestInit = {},
    reqOpts: RequestOptions = {}
  ): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    if (reqOpts.signal) {
      if (reqOpts.signal.aborted) {
        controller.abort();
      } else {
        reqOpts.signal.addEventListener("abort", () => controller.abort(), { once: true });
      }
    }

    const headers: Record<string, string> = {
      "X-OSD-Client-Version": this.clientVersion,
      ...((init.headers as Record<string, string> | undefined) ?? {}),
    };
    if (this.apiKey) headers["X-OSD-API-Key"] = this.apiKey;
    if (this.bearerToken) headers["Authorization"] = `Bearer ${this.bearerToken}`;

    try {
      const resp = await this.fetchImpl(`${this.baseUrl}${path}`, {
        ...init,
        headers,
        signal: controller.signal,
      });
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
    } finally {
      clearTimeout(timer);
    }
  }

  async health(reqOpts?: RequestOptions): Promise<{ status: string; version: string; mode: string }> {
    return this.requestJson("/health", {}, reqOpts);
  }

  async analyzeText(
    text: string,
    options: { languageHint?: string; saveToHistory?: boolean; signal?: AbortSignal } = {}
  ): Promise<AnalysisResult> {
    return this.requestJson<AnalysisResult>(
      "/api/v1/analyze/text",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text,
          language_hint: options.languageHint ?? null,
          save_to_history: options.saveToHistory ?? false,
        }),
      },
      { signal: options.signal }
    );
  }

  async analyzeUrl(
    url: string,
    saveToHistory = false,
    reqOpts?: RequestOptions
  ): Promise<AnalysisResult> {
    return this.requestJson<AnalysisResult>(
      "/api/v1/analyze/url",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, save_to_history: saveToHistory }),
      },
      reqOpts
    );
  }

  async analyzeEmail(
    rawEmail: string,
    saveToHistory = false,
    reqOpts?: RequestOptions
  ): Promise<AnalysisResult> {
    return this.requestJson<AnalysisResult>(
      "/api/v1/analyze/email",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ raw_email: rawEmail, save_to_history: saveToHistory }),
      },
      reqOpts
    );
  }

  async analyzeConversation(
    conversationText: string,
    options: { languageHint?: string; saveToHistory?: boolean; signal?: AbortSignal } = {}
  ): Promise<Record<string, unknown>> {
    return this.requestJson<Record<string, unknown>>(
      "/api/v1/analyze/conversation",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          conversation_text: conversationText,
          language_hint: options.languageHint ?? null,
          save_to_history: options.saveToHistory ?? false,
        }),
      },
      { signal: options.signal }
    );
  }

  async analyzeBatch(
    items: Array<{ text?: string; url?: string; languageHint?: string }>,
    saveToHistory = false,
    reqOpts?: RequestOptions
  ): Promise<AnalysisResult[]> {
    const out: AnalysisResult[] = [];
    for (const item of items) {
      if (item.url && !item.text) {
        out.push(await this.analyzeUrl(item.url, saveToHistory, reqOpts));
      } else {
        out.push(
          await this.analyzeText(item.text ?? "", {
            languageHint: item.languageHint,
            saveToHistory,
            signal: reqOpts?.signal,
          })
        );
      }
    }
    return out;
  }

  async lookupIntel(value: string, reqOpts?: RequestOptions): Promise<{ count: number; matches: unknown[] }> {
    const q = encodeURIComponent(value);
    return this.requestJson(`/api/v1/intel/lookup?value=${q}`, {}, reqOpts);
  }

  async listCountries(reqOpts?: RequestOptions): Promise<{ count: number; countries: unknown[] }> {
    return this.requestJson("/api/v1/countries", {}, reqOpts);
  }

  async callGuardTool(
    toolName: string,
    args: Record<string, unknown> = {},
    reqOpts?: RequestOptions
  ): Promise<GuardToolDecision> {
    return this.requestJson<GuardToolDecision>(
      `/api/v1/guard/tools/${encodeURIComponent(toolName)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(args),
      },
      reqOpts
    );
  }
}
