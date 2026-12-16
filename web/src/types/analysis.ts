export type InputType = "text" | "url" | "combined" | "email" | "image" | "qr" | "audio";
export type RiskCategory = "low" | "moderate" | "high" | "critical";
export type UncertaintyLevel = "low" | "medium" | "high";
export type Severity = "low" | "medium" | "high" | "critical";

export interface EvidenceItem {
  detector: string;
  indicator_id: string;
  snippet: string;
  description: string;
}

export interface Indicator {
  id: string;
  detector: string;
  category: string;
  severity: Severity;
  weight: number;
  title: string;
  explanation: string;
  recommended_action?: string | null;
}

export interface UncertaintyAssessment {
  level: UncertaintyLevel;
  reasons: string[];
}

export interface AnalysisResult {
  analysis_id: string;
  input_type: InputType;
  risk_category: RiskCategory;
  risk_score: number;
  score_interpretation: string;
  uncertainty: UncertaintyAssessment;
  scam_categories: string[];
  indicators: Indicator[];
  supporting_evidence: EvidenceItem[];
  detector_versions: Record<string, string>;
  recommended_actions: string[];
  limitations: string[];
  analyzed_at: string;
  processing_time_ms: number;
  summary: string;
}

export interface HistorySummaryItem {
  analysis_id: string;
  input_type: InputType;
  risk_category: RiskCategory;
  risk_score: number;
  scam_categories: string[];
  input_preview: string;
  analyzed_at: string;
}
