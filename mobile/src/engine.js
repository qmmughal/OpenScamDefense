import { CANONICAL_BUNDLE } from "../../rules/dist/canonical_rules.js";

const COMPILED_RULES = (CANONICAL_BUNDLE.rules || []).map((r) => ({
  id: r.id,
  category: r.category,
  severity: r.severity,
  weight: r.weight,
  title: r.title,
  explanation: r.explanation,
  action: r.action,
  patterns: (r.patterns || []).map((p) => new RegExp(p, "i")),
  negativePatterns: (r.negativePatterns || []).map((p) => new RegExp(p, "i")),
}));

const OFFICIAL_DOMAINS = new Set(Object.keys(CANONICAL_BUNDLE.protectedDomains || {}));
// Brand-owned regional/sibling domains (e.g. amazon.co.uk) that are official, not lookalikes.
const OFFICIAL_ALIASES = new Set(Object.values(CANONICAL_BUNDLE.officialDomainAliases || {}).flat());
const OFFICIAL_BRAND_TLDS = new Set(CANONICAL_BUNDLE.officialBrandTlds || []);
const SUSPICIOUS_TLDS = new Set(CANONICAL_BUNDLE.suspiciousTlds || []);
const AUTH_KEYWORDS = CANONICAL_BUNDLE.authKeywords || [];

function normalizeLeetspeak(label) {
  return String(label || "")
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/4/g, "a")
    .replace(/5/g, "s");
}

function scoreToCategory(score) {
  if (score >= 80) return "critical";
  if (score >= 55) return "high";
  if (score >= 25) return "moderate";
  return "low";
}

function aggregateWeights(indicators) {
  let prod = 1.0;
  for (const ind of indicators) {
    prod *= 1.0 - Math.min(0.95, Math.max(0.0, ind.weight || 0.4));
  }
  return Math.round((1.0 - prod) * 1000) / 10;
}

export function analyzeMobileText(text, localIntelDomains = []) {
  const raw = String(text || "");
  if (!raw.trim()) {
    return {
      riskCategory: "low",
      riskScore: 0,
      indicators: [],
      offline: true,
      disclaimer: "Low risk is never a guarantee of safety.",
    };
  }
  const indicators = [];
  for (const rule of COMPILED_RULES) {
    if (rule.negativePatterns.some((n) => n.test(raw))) continue;
    if (rule.patterns.some((p) => p.test(raw))) {
      indicators.push({
        id: rule.id,
        category: rule.category,
        severity: rule.severity,
        weight: rule.weight,
        title: rule.title,
        explanation: rule.explanation,
        action: rule.action,
      });
    }
  }
  for (const dom of localIntelDomains || []) {
    const cleanDom = String(dom || "").trim().toLowerCase();
    if (cleanDom && raw.toLowerCase().includes(cleanDom)) {
      indicators.push({
        id: "mobile_local_intel_match",
        category: "phishing",
        severity: "critical",
        weight: 0.85,
        title: "Local threat intelligence match",
        explanation: `Matched offline indicator '${cleanDom}'.`,
        action: "Avoid opening links or interacting with this sender.",
      });
      break;
    }
  }
  const riskScore = aggregateWeights(indicators);
  return {
    riskCategory: scoreToCategory(riskScore),
    riskScore,
    indicators,
    offline: true,
    disclaimer: "Low risk is never a guarantee of safety. Scores are uncalibrated heuristics.",
  };
}

export function analyzeMobileUrl(url, localIntelDomains = []) {
  const trimmed = String(url || "").trim();
  const indicators = [];
  if (!trimmed) {
    return { riskCategory: "low", riskScore: 0, indicators, offline: true };
  }
  if (/^(?:javascript|data|vbscript|file):/i.test(trimmed)) {
    indicators.push({
      id: "dangerous_uri_scheme",
      category: "suspicious_url",
      severity: "critical",
      weight: 0.9,
      title: "Dangerous URI scheme",
      explanation: "Non-HTTP executable/local URI scheme detected.",
      action: "Do not open this link.",
    });
  } else {
    try {
      const parsed = new URL(trimmed.includes("://") ? trimmed : `https://${trimmed}`);
      const host = parsed.hostname.toLowerCase();
      if (host.includes("xn--")) {
        indicators.push({
          id: "punycode_idn",
          category: "homograph_impersonation",
          severity: "high",
          weight: 0.65,
          title: "Punycode internationalized domain",
          explanation: `Host '${host}' uses Punycode IDN encoding.`,
          action: "Verify the domain carefully for lookalike characters.",
        });
      }
      const tld = host.split(".").pop();
      if (tld && SUSPICIOUS_TLDS.has(`.${tld}`)) {
        indicators.push({
          id: "suspicious_tld",
          category: "suspicious_url",
          severity: "medium",
          weight: 0.45,
          title: "High-abuse TLD indicator",
          explanation: `Domain '${host}' uses TLD '.${tld}'.`,
          action: "Verify official brand websites directly.",
        });
      }
      const leetHost = normalizeLeetspeak(host);
      const isOfficial = OFFICIAL_BRAND_TLDS.has(tld) || [...OFFICIAL_DOMAINS, ...OFFICIAL_ALIASES].some(
        (official) => host === official || host.endsWith(`.${official}`)
      );
      for (const official of isOfficial ? [] : OFFICIAL_DOMAINS) {
        const brandToken = official.split(".")[0];
        if (
          host !== official &&
          !host.endsWith(`.${official}`) &&
          (host.includes(brandToken) || (brandToken.length >= 5 && leetHost.includes(brandToken)))
        ) {
          indicators.push({
            id: "brand_impersonation_url",
            category: "impersonation",
            severity: "high",
            weight: 0.72,
            title: "Potential brand impersonation hostname",
            explanation: `Hostname '${host}' resembles '${official}' without being under it.`,
            action: `Navigate manually to ${official} instead.`,
          });
          break;
        }
      }
      if (!isOfficial && AUTH_KEYWORDS.some((kw) => host.includes(kw) || parsed.pathname.toLowerCase().includes(kw))) {
        indicators.push({
          id: "auth_lure_in_untrusted_url",
          category: "phishing",
          severity: "medium",
          weight: 0.45,
          title: "Authentication lure keyword in untrusted URL",
          explanation: "URL contains verification/signin keywords on an unverified domain.",
          action: "Verify the official website directly.",
        });
      }
      for (const bad of localIntelDomains || []) {
        const b = String(bad || "").trim().toLowerCase();
        if (b && (host === b || host.endsWith(`.${b}`))) {
          indicators.push({
            id: "mobile_intel_url_hit",
            category: "phishing",
            severity: "critical",
            weight: 0.88,
            title: "Matched offline threat intelligence",
            explanation: `Host '${host}' matches local verified indicator '${b}'.`,
            action: "Do not proceed to this site.",
          });
          break;
        }
      }
    } catch {
      indicators.push({
        id: "malformed_url",
        category: "suspicious_url",
        severity: "medium",
        weight: 0.45,
        title: "Malformed URL string",
        explanation: "Could not parse URL cleanly.",
        action: "Do not open untrusted links.",
      });
    }
  }
  const riskScore = aggregateWeights(indicators);
  return {
    riskCategory: scoreToCategory(riskScore),
    riskScore,
    indicators,
    offline: true,
    disclaimer: "Low risk is never a guarantee of safety.",
  };
}

export function analyzeMobileQrPayload(qrPayload, localIntelDomains = []) {
  const payload = String(qrPayload || "").trim();
  if (/^(?:https?:|www\.|javascript:|data:)/i.test(payload)) {
    return analyzeMobileUrl(payload, localIntelDomains);
  }
  return analyzeMobileText(payload, localIntelDomains);
}

export function analyzeMobileConversation(messages = [], localIntelDomains = []) {
  const joined = Array.isArray(messages) ? messages.join("\n") : String(messages || "");
  return analyzeMobileText(joined, localIntelDomains);
}

export async function analyzeWithSelfHostedApi({
  apiBaseUrl,
  text,
  apiKey = null,
  fetchImpl = globalThis.fetch,
}) {
  const base = String(apiBaseUrl || "").replace(/\/+$/, "");
  if (!base) throw new Error("Self-hosted apiBaseUrl must be explicitly configured by the user.");
  const headers = { "Content-Type": "application/json" };
  if (apiKey) headers["X-OSD-API-Key"] = apiKey;
  const resp = await fetchImpl(`${base}/api/v1/analyze/text`, {
    method: "POST",
    headers,
    body: JSON.stringify({ text, save_to_history: false }),
  });
  if (!resp.ok) {
    throw new Error(`Self-hosted API returned HTTP ${resp.status}`);
  }
  return await resp.json();
}
