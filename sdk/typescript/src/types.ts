export type InputType = "text" | "url" | "combined" | "email" | "image" | "qr" | "audio";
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

export interface ClientOptions {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
}
