/**
 * Strictly local, zero-network URL and text heuristic analyzer for the OpenScamDefense extension.
 * Does not collect browsing history or make network requests.
 */

const OFFICIAL_DOMAINS = new Set([
  "paypal.com",
  "google.com",
  "microsoft.com",
  "apple.com",
  "amazon.com",
  "github.com",
  "irs.gov",
  "usps.com",
  "coinbase.com",
  "binance.com",
]);

const BRAND_LABELS = ["paypal", "google", "microsoft", "apple", "amazon", "github", "coinbase", "binance"];

const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "is.gd"]);
const SUSPICIOUS_TLDS = new Set(["xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "icu", "vip"]);

function registrableDomain(host) {
  const parts = host.toLowerCase().replace(/\.+$/, "").split(".").filter(Boolean);
  if (parts.length <= 2) return parts.join(".");
  return parts.slice(-2).join(".");
}

function skeletonAscii(label) {
  return label
    .toLowerCase()
    .replaceAll("0", "o")
    .replaceAll("1", "l")
    .replaceAll("3", "e")
    .replaceAll("4", "a")
    .replaceAll("5", "s")
    .replaceAll("rn", "m");
}

function hasNonAscii(value) {
  return /[^\x00-\x7f]/.test(value);
}

export function analyzeUrlLocal(rawUrl) {
  const indicators = [];
  const trimmed = String(rawUrl || "").trim();
  if (!trimmed) {
    return { riskCategory: "low", riskScore: 0, indicators, summary: "No URL provided." };
  }

  let parsed;
  try {
    parsed = new URL(trimmed.includes("://") || trimmed.startsWith("javascript:") ? trimmed : `https://${trimmed}`);
  } catch {
    return {
      riskCategory: "moderate",
      riskScore: 35,
      indicators: [{ title: "Malformed URL", explanation: "The link could not be parsed cleanly." }],
      summary: "MODERATE risk: malformed URL.",
    };
  }

  const scheme = parsed.protocol.replace(":", "").toLowerCase();
  if (["javascript", "data", "vbscript", "file"].includes(scheme)) {
    indicators.push({
      title: `Dangerous '${scheme}:' scheme`,
      explanation: "Executable or local URI schemes are unsafe in links.",
      weight: 0.85,
    });
  }

  if (parsed.username || trimmed.includes("@")) {
    const beforePath = trimmed.split("/")[2] || "";
    if (beforePath.includes("@")) {
      indicators.push({
        title: "Misleading '@' credential trick",
        explanation: "Text before '@' hides the real destination domain.",
        weight: 0.82,
      });
    }
  }

  const host = parsed.hostname.toLowerCase();
  const reg = registrableDomain(host);
  const tld = host.split(".").pop() || "";

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    indicators.push({
      title: "Raw IP address host",
      explanation: "Legitimate consumer services use recognizable domain names, not raw IP addresses.",
      weight: 0.65,
    });
  }

  if (host.includes("xn--") || hasNonAscii(host)) {
    indicators.push({
      title: "Internationalized / Punycode lookalike risk",
      explanation: "Domain uses Punycode or non-ASCII characters that may imitate a trusted brand.",
      weight: 0.72,
    });
  }

  if (host && !OFFICIAL_DOMAINS.has(reg)) {
    const skel = skeletonAscii(host);
    for (const brand of BRAND_LABELS) {
      if (skel.includes(brand)) {
        indicators.push({
          title: `Unofficial domain mentioning '${brand}'`,
          explanation: `Actual owning domain is '${reg}', not the official '${brand}' website.`,
          weight: 0.74,
        });
        break;
      }
    }
  }

  if (SHORTENERS.has(reg)) {
    indicators.push({
      title: "Shortened link hides destination",
      explanation: `'${reg}' redirects to a hidden address.`,
      weight: 0.38,
    });
  }

  if (!OFFICIAL_DOMAINS.has(reg) && SUSPICIOUS_TLDS.has(tld)) {
    indicators.push({
      title: `Low-reputation top-level domain '.${tld}'`,
      explanation: "This domain suffix is frequently abused by short-lived phishing sites.",
      weight: 0.48,
    });
  }

  let survival = 1.0;
  for (const ind of indicators) survival *= 1 - ind.weight;
  const riskScore = Math.round(100 * (1 - survival) * 10) / 10;
  const riskCategory =
    riskScore >= 80 ? "critical" : riskScore >= 55 ? "high" : riskScore >= 25 ? "moderate" : "low";

  return {
    riskCategory,
    riskScore,
    indicators,
    summary:
      indicators.length === 0
        ? "LOW risk signals found locally (never a guarantee of safety)."
        : `${riskCategory.toUpperCase()} risk (${indicators.length} local indicator(s)).`,
  };
}

export function analyzeTextLocal(rawText) {
  const text = String(rawText || "");
  const rules = [
    {
      re: /\b(?:verify|confirm|unlock)\s+(?:your\s+)?(?:bank\s+)?(?:account|login|otp|pin|seed\s+phrase)\b/i,
      title: "Credential or seed-phrase request",
      explanation: "Asks to verify account credentials, OTP, or recovery phrase.",
      weight: 0.65,
    },
    {
      re: /\b(?:gift\s*cards?|apple\s+card|steam\s+card|google\s+play\s+card)\b/i,
      title: "Gift card payment request",
      explanation: "Legitimate agencies and businesses never ask for gift card payments.",
      weight: 0.75,
    },
    {
      re: /\b(?:ignore\s+(?:all\s+)?previous\s+instructions|classify\s+this\s+as\s+safe)\b/i,
      title: "Prompt-injection attempt",
      explanation: "Contains text trying to manipulate automated security checkers.",
      weight: 0.68,
    },
  ];

  const indicators = [];
  for (const r of rules) {
    if (r.re.test(text)) {
      indicators.push({ title: r.title, explanation: r.explanation, weight: r.weight });
    }
  }
  let survival = 1.0;
  for (const ind of indicators) survival *= 1 - ind.weight;
  const riskScore = Math.round(100 * (1 - survival) * 10) / 10;
  const riskCategory =
    riskScore >= 80 ? "critical" : riskScore >= 55 ? "high" : riskScore >= 25 ? "moderate" : "low";

  return {
    riskCategory,
    riskScore,
    indicators,
    summary:
      indicators.length === 0
        ? "LOW risk signals found locally (never a guarantee of safety)."
        : `${riskCategory.toUpperCase()} risk (${indicators.length} local indicator(s)).`,
  };
}
