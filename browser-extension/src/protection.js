import { analyzeUrlLocal } from "./local_analyzer.js";

/**
 * Normalize a URL or hostname into a lowercase host string without leading dot or port.
 */
export function normalizeHost(hostOrUrl) {
  if (!hostOrUrl || typeof hostOrUrl !== "string") return "";
  const trimmed = hostOrUrl.trim().toLowerCase();
  if (!trimmed) return "";
  try {
    const withScheme = trimmed.includes("://") ? trimmed : `https://${trimmed}`;
    return new URL(withScheme).hostname.toLowerCase();
  } catch {
    return trimmed.split("/")[0].split(":")[0];
  }
}

export function isSiteAllowed(url, allowedSites = []) {
  const host = normalizeHost(url);
  if (!host) return false;
  return (allowedSites || []).some((entry) => {
    const norm = normalizeHost(entry);
    return norm && (host === norm || host.endsWith(`.${norm}`));
  });
}

export function addSiteException(url, allowedSites = []) {
  const host = normalizeHost(url);
  if (!host) return [...(allowedSites || [])];
  const existing = new Set((allowedSites || []).map(normalizeHost).filter(Boolean));
  existing.add(host);
  return Array.from(existing).sort();
}

export function removeSiteException(url, allowedSites = []) {
  const host = normalizeHost(url);
  return (allowedSites || []).map(normalizeHost).filter((item) => item && item !== host);
}

/**
 * Check a URL strictly against a local Set/Array of verified OpenScamIntel bad domains/hosts.
 */
export function matchLocalIntelCache(url, localIntelDomains = []) {
  const host = normalizeHost(url);
  if (!host) return { matched: false, matchedDomain: null };
  const normalizedList = Array.from(localIntelDomains || []).map(normalizeHost).filter(Boolean);
  for (const domain of normalizedList) {
    if (host === domain || host.endsWith(`.${domain}`)) {
      return { matched: true, matchedDomain: domain };
    }
  }
  return { matched: false, matchedDomain: null };
}

/**
 * Evaluate a top-level navigation URL offline when real-time protection is explicitly opted in.
 * Never records browsing history.
 */
export function evaluateNavigationUrl(url, options = {}) {
  const enabled = Boolean(options.enabled);
  const allowedSites = options.allowedSites || [];
  const localIntelDomains = options.localIntelDomains || [];

  if (!enabled) {
    return { checked: false, action: "allow", riskCategory: "low", riskScore: 0, indicators: [] };
  }
  if (!url || !/^https?:/i.test(url)) {
    return { checked: false, action: "allow", riskCategory: "low", riskScore: 0, indicators: [] };
  }
  if (isSiteAllowed(url, allowedSites)) {
    return {
      checked: true,
      bypassedByUserException: true,
      action: "allow",
      riskCategory: "low",
      riskScore: 0,
      indicators: [],
    };
  }

  const base = analyzeUrlLocal(url);
  const intel = matchLocalIntelCache(url, localIntelDomains);
  const indicators = [...(base.indicators || [])];
  let riskScore = base.riskScore || 0;
  let riskCategory = base.riskCategory || "low";

  if (intel.matched) {
    indicators.push({
      id: "local_intel_domain_match",
      category: "phishing",
      severity: "high",
      title: "Matched local offline threat-intelligence list",
      explanation: `Domain '${intel.matchedDomain}' appears in your local verified threat-intelligence cache.`,
    });
    riskScore = Math.max(riskScore, 85);
    riskCategory = "critical";
  }

  const shouldWarn = ["high", "critical"].includes(riskCategory) || riskScore >= 60;
  return {
    checked: true,
    bypassedByUserException: false,
    action: shouldWarn ? "warn_interstitial" : "allow",
    riskCategory,
    riskScore,
    summary: base.summary,
    indicators,
  };
}

/**
 * Evaluate anchor hrefs on a page locally to identify suspicious destination links for highlighting.
 */
export function findSuspiciousLinks(links = [], options = {}) {
  const allowedSites = options.allowedSites || [];
  const localIntelDomains = options.localIntelDomains || [];
  const flagged = [];
  for (const href of links) {
    if (!href || isSiteAllowed(href, allowedSites)) continue;
    const intel = matchLocalIntelCache(href, localIntelDomains);
    const parsed = analyzeUrlLocal(href);
    if (intel.matched || ["high", "critical"].includes(parsed.riskCategory)) {
      flagged.push({
        href,
        riskCategory: intel.matched ? "critical" : parsed.riskCategory,
        riskScore: Math.max(parsed.riskScore || 0, intel.matched ? 85 : 0),
        reasons: (parsed.indicators || []).map((i) => i.title),
      });
    }
  }
  return flagged;
}

/**
 * Inspect login form structural metadata strictly WITHOUT accessing or accepting password values.
 */
export function inspectLoginFormMetadata(pageUrl, formMeta = {}) {
  if ("passwordValue" in formMeta || "value" in formMeta) {
    throw new Error("Privacy policy violation: inspectLoginFormMetadata refuses password field values.");
  }
  const hasPasswordField = Boolean(formMeta.hasPasswordField);
  if (!hasPasswordField) {
    return { suspicious: false, reasons: [] };
  }

  const reasons = [];
  const pageHost = normalizeHost(pageUrl);
  const actionUrl = formMeta.action || pageUrl;
  const actionHost = normalizeHost(actionUrl);

  if (typeof actionUrl === "string" && actionUrl.toLowerCase().startsWith("http://")) {
    reasons.push("Login form submits over unencrypted HTTP instead of HTTPS.");
  }
  if (actionHost && pageHost && actionHost !== pageHost && !actionHost.endsWith(`.${pageHost}`)) {
    reasons.push(`Password form submits credentials to a different host ('${actionHost}').`);
  }
  const urlAssessment = analyzeUrlLocal(pageUrl);
  if (["high", "critical"].includes(urlAssessment.riskCategory)) {
    reasons.push(`Current login page URL triggered ${urlAssessment.riskCategory.toUpperCase()} phishing indicators.`);
  }
  return {
    suspicious: reasons.length > 0,
    reasons,
    pageHost,
    actionHost,
  };
}
