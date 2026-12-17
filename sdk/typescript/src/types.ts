export type InputType =
  | "text"
  | "url"
  | "combined"
  | "email"
  | "image"
  | "qr"
  | "audio"
  | "conversation"
  | "document";
export type RiskCategory = "low" | "moderate" | "high" | "critical";

export interface Indicator {
  id: string;
  detector: string;
  category: string;
  severity: "low" | "medium" | "high" | "critical";
  weight: number;
  title: string;
  explanation: string;
  recommended_action?: string | null;
}

export interface AnalysisResult {
  analysis_id: string;
  input_type: InputType;
  risk_category: RiskCategory;
  risk_score: number;
  score_interpretation: string;
  uncertainty: {
    level: "low" | "medium" | "high";
    reasons: string[];
  };
  scam_categories: string[];
  indicators: Indicator[];
  supporting_evidence: Array<{
    detector: string;
    indicator_id: string;
    snippet: string;
    description: string;
  }>;
  detector_versions: Record<string, string>;
  recommended_actions: string[];
  limitations: string[];
  analyzed_at: string;
  processing_time_ms: number;
  summary: string;
}

export interface GuardToolDecision {
  tool: string;
  decision: "allow" | "require_approval" | "block";
  allowed_to_proceed: boolean;
  requires_human_approval: boolean;
  mandatory_approval_reason?: string | null;
  risk_category: RiskCategory;
  risk_score: number;
  sensitive_data_detected: boolean;
  reasons: string[];
  recommended_actions: string[];
}

export interface ClientOptions {
  baseUrl?: string;
  apiKey?: string;
  bearerToken?: string;
  clientVersion?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export interface RequestOptions {
  signal?: AbortSignal;
}
