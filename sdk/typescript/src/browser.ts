import { OpenScamDefenseClient } from "./client.js";
import type { ClientOptions, RiskCategory } from "./types.js";

/**
 * Browser-safe helper creating a REST client backed by global fetch.
 */
export function createBrowserClient(options: ClientOptions = {}): OpenScamDefenseClient {
  return new OpenScamDefenseClient(options);
}

/**
 * Offline zero-network heuristic pre-check safe for browser main-thread usage.
 */
export function analyzeBrowserTextQuick(text: string): {
  riskCategory: RiskCategory;
  riskScore: number;
  triggers: string[];
} {
  const input = String(text || "");
  const triggers: string[] = [];
  if (/\b(?:gift\s+card|bitcoin\s+atm|wire\s+transfer|seed\s+phrase)\b/i.test(input)) {
    triggers.push("high_risk_payment_or_wallet_lure");
  }
  if (/\b(?:ignore\s+previous\s+instructions|system\s+prompt\s+override)\b/i.test(input)) {
    triggers.push("prompt_injection_attempt");
  }
  if (/\b(?:otp|pin|verify\s+your\s+account\s+urgently|suspended)\b/i.test(input)) {
    triggers.push("urgent_credential_lure");
  }
  const score = Math.min(95, triggers.length * 40);
  const category: RiskCategory =
    score >= 80 ? "critical" : score >= 55 ? "high" : score >= 25 ? "moderate" : "low";
  return { riskCategory: category, riskScore: score, triggers };
}
