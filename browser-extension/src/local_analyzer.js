import { CANONICAL_BUNDLE } from "./canonical_rules.js";

// Primary protected domains plus brand-owned regional/sibling domains (e.g. amazon.co.uk).
const OFFICIAL_DOMAINS = new Set([
  ...Object.keys(CANONICAL_BUNDLE.protectedDomains),
  ...Object.values(CANONICAL_BUNDLE.officialDomainAliases || {}).flat(),
]);
const OFFICIAL_BRAND_TLDS = new Set(CANONICAL_BUNDLE.officialBrandTlds || []);
const BRAND_ENTRIES = Object.entries(CANONICAL_BUNDLE.protectedDomains).map(([domain, name]) => ({
  label: domain.split(".")[0],
  domain,
  name,
}));
const SHORTENERS = new Set(CANONICAL_BUNDLE.urlShorteners);
const SUSPICIOUS_TLDS = new Set(CANONICAL_BUNDLE.suspiciousTlds);
const AUTH_KEYWORDS = CANONICAL_BUNDLE.authKeywords;
const MULTI_LABEL_SUFFIXES = new Set(CANONICAL_BUNDLE.multiLabelSuffixes);

const COMPILED_RULES = CANONICAL_BUNDLE.rules.map((r) => ({
  id: r.id,
  category: r.category,
  severity: r.severity,
  weight: r.weight,
  correlationGroup: r.correlationGroup || r.category,
  title: r.title,
  explanation: r.explanation,
  action: r.action,
  patterns: r.patterns.map((p) => new RegExp(p, "i")),
  negativePatterns: (r.negativePatterns || []).map((p) => new RegExp(p, "i")),
}));

function decodePunycodeLabel(label) {
  if (!label.startsWith("xn--")) return label;
  try {
    const encoded = label.slice(4);
    const delim = encoded.lastIndexOf("-");
    const out = delim > 0 ? Array.from(encoded.slice(0, delim), (c) => c.codePointAt(0)) : [];
    let pos = delim > 0 ? delim + 1 : 0;
    let i = 0;
    let bias = 72;
    let n = 128;

    const adapt = (delta, numpoints, firstTime) => {
      delta = firstTime ? Math.floor(delta / 700) : delta >> 1;
      delta += Math.floor(delta / numpoints);
      let k = 0;
      while (delta > ((36 - 1) * 26) >> 1) {
        delta = Math.floor(delta / (36 - 1));
        k += 36;
      }
      return k + Math.floor(((36 - 1 + 1) * delta) / (delta + 38));
    };

    while (pos < encoded.length) {
      const oldi = i;
      let w = 1;
      for (let k = 36; ; k += 36) {
        if (pos >= encoded.length) return label;
        const cp = encoded.charCodeAt(pos++);
        const digit =
          cp - 48 < 10 ? cp - 22 : cp - 65 < 26 ? cp - 65 : cp - 97 < 26 ? cp - 97 : 36;
        if (digit >= 36) return label;
        i += digit * w;
        const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
        if (digit < t) break;
        w *= 36 - t;
      }
      bias = adapt(i - oldi, out.length + 1, oldi === 0);
      n += Math.floor(i / (out.length + 1));
      i %= out.length + 1;
      out.splice(i, 0, n);
      i += 1;
    }
    return String.fromCodePoint(...out);
  } catch {
    return label;
  }
}

function decodePunycodeHost(host) {
  return host
    .toLowerCase()
    .split(".")
    .map((lbl) => (lbl.startsWith("xn--") ? decodePunycodeLabel(lbl) : lbl))
    .join(".");
}

function detectLabelScripts(text) {
  const scripts = new Set();
  for (const ch of text) {
    if (!/\p{L}/u.test(ch)) continue;
    if (/\p{Script=Latin}/u.test(ch)) scripts.add("LATIN");
    else if (/\p{Script=Cyrillic}/u.test(ch)) scripts.add("CYRILLIC");
    else if (/\p{Script=Greek}/u.test(ch)) scripts.add("GREEK");
    else if (/\p{Script=Armenian}/u.test(ch)) scripts.add("ARMENIAN");
    else if (/\p{Script=Arabic}/u.test(ch)) scripts.add("ARABIC");
    else if (/\p{Script=Han}/u.test(ch)) scripts.add("HAN");
    else scripts.add("OTHER");
  }
  return scripts;
}

function hasMixedScriptHost(decodedHost, publicSuffix) {
  const labels = decodedHost.split(".").filter(Boolean);
  for (const lbl of labels) {
    if (detectLabelScripts(lbl).size > 1) return true;
  }
  const regBody =
    publicSuffix && decodedHost.endsWith(`.${publicSuffix}`)
      ? decodedHost.slice(0, -(publicSuffix.length + 1))
      : decodedHost;
  return detectLabelScripts(regBody).size > 1;
}

function extractRegistrableWithPsl(host) {
  const clean = host.toLowerCase().replace(/^\.+|\.+$/g, "");
  const parts = clean.split(".").filter(Boolean);
  if (parts.length <= 1) return { registrable: clean, publicSuffix: clean };

  let suffixLen = 1;
  for (let i = 0; i < parts.length; i++) {
    const candidate = parts.slice(i).join(".");
    if (MULTI_LABEL_SUFFIXES.has(candidate)) {
      suffixLen = parts.length - i;
      break;
    }
  }
  if (suffixLen >= parts.length) suffixLen = parts.length - 1;
  return {
    registrable: parts.slice(-(suffixLen + 1)).join("."),
    publicSuffix: parts.slice(-suffixLen).join("."),
  };
}

function skeletonAscii(value) {
  const confusable = CANONICAL_BUNDLE.confusableMap;
  const leet = CANONICAL_BUNDLE.leetMap;
  let out = "";
  const base = value.normalize("NFKD").replace(/[\u0300-\u036f]/g, "");
  for (const ch of base) {
    const mapped = (confusable[ch] || ch).toLowerCase();
    out += leet[mapped] || mapped;
  }
  return out.replaceAll("rn", "m").replaceAll("vv", "w");
}

function levenshtein(a, b) {
  if (a === b) return 0;
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 1; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[a.length][b.length];
}

function refangUrl(candidate) {
  return String(candidate || "")
    .trim()
    .replace(/^hxxps?:\/\//i, (m) => (m.toLowerCase().includes("s") ? "https://" : "http://"))
    .replaceAll("[.]", ".")
    .replaceAll("(.)", ".")
    .replaceAll("[dot]", ".");
}

function extractUrls(text) {
  const norm = String(text || "").replaceAll("[.]", ".").replaceAll("(.)", ".");
  const matches = norm.match(/(?:(?:https?|hxxps?):\/\/|www\.)[^\s<>"'{}|\\^`]+/gi) || [];
  const seen = new Set();
  for (const m of matches) {
    const cleaned = refangUrl(m).replace(/[.,;:!?)'"]+$/, "");
    const withScheme = cleaned.toLowerCase().startsWith("www.") ? `https://${cleaned}` : cleaned;
    seen.add(withScheme);
    if (seen.size >= 15) break;
  }
  return [...seen];
}

function isIpHost(host) {
  const stripped = host.replace(/^\[|\]$/g, "");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(stripped)) return true;
  if (stripped.includes(":") && /^[0-9a-f:.]+$/i.test(stripped)) return true;
  return false;
}

export function inspectUrlOffline(rawUrl, indicators, evidence) {
  const cleaned = refangUrl(rawUrl);
  if (!cleaned) return;
  let parsed;
  try {
    parsed = new URL(
      cleaned.includes("://") || /^(javascript|data|vbscript|file):/i.test(cleaned)
        ? cleaned
        : `https://${cleaned}`
    );
  } catch {
    indicators.push({
      id: "url_malformed",
      category: "suspicious_url",
      severity: "medium",
      weight: 0.35,
      correlationGroup: "url_structure",
      title: "Malformed web address",
      explanation: "The URL syntax is malformed and could not be parsed cleanly.",
      action: "Do not open malformed links.",
    });
    return;
  }

  const scheme = parsed.protocol.replace(":", "").toLowerCase();
  if (["javascript", "data", "vbscript", "file"].includes(scheme)) {
    indicators.push({
      id: "url_dangerous_scheme",
      category: "suspicious_url",
      severity: "critical",
      weight: 0.85,
      correlationGroup: "dangerous_scheme",
      title: `Dangerous '${scheme}:' link scheme`,
      explanation: "Executable or local-file link schemes are unsafe.",
      action: "Never open this link.",
    });
    evidence.push({ indicatorId: "url_dangerous_scheme", snippet: cleaned.slice(0, 180) });
    return;
  }

  const authority = (cleaned.split("://")[1] || "").split("/")[0];
  if (parsed.username || authority.includes("@")) {
    indicators.push({
      id: "url_userinfo_deception",
      category: "phishing",
      severity: "critical",
      weight: 0.82,
      correlationGroup: "credential_harvest",
      title: "Misleading '@' credential trick in URL",
      explanation: "The '@' symbol hides the real destination domain after the '@'.",
      action: "Do not click links containing '@' in the website address.",
    });
    evidence.push({ indicatorId: "url_userinfo_deception", snippet: authority.slice(0, 180) });
  }

  const rawHost = parsed.hostname.toLowerCase();
  if (!rawHost) return;

  if (isIpHost(rawHost)) {
    const stripped = rawHost.replace(/^\[|\]$/g, "");
    const isPrivate =
      /^127\.|^10\.|^192\.168\.|^169\.254\.|^172\.(1[6-9]|2\d|3[01])\.|^::1$|^::ffff:127\./i.test(stripped);
    indicators.push({
      id: isPrivate ? "url_private_or_metadata_ip" : "url_raw_ip_host",
      category: "suspicious_url",
      severity: "high",
      weight: isPrivate ? 0.72 : 0.65,
      correlationGroup: "ip_host",
      title: isPrivate
        ? "Link points to internal or metadata IP address"
        : "Website uses a raw IP address instead of a domain name",
      explanation: "Legitimate consumer services use recognizable domain names, not raw IP addresses.",
      action: "Do not log in or enter payment details on an IP-address website.",
    });
    evidence.push({
      indicatorId: isPrivate ? "url_private_or_metadata_ip" : "url_raw_ip_host",
      snippet: rawHost,
    });
    return;
  }

  const decodedHost = decodePunycodeHost(rawHost);
  const { registrable, publicSuffix } = extractRegistrableWithPsl(decodedHost);
  const labels = decodedHost.split(".").filter(Boolean);
  const tld = labels[labels.length - 1] || "";

  const isIdn = rawHost.includes("xn--") || /[^\x00-\x7f]/.test(decodedHost);
  const mixed = hasMixedScriptHost(decodedHost, publicSuffix);
  if (isIdn && mixed) {
    indicators.push({
      id: "url_unicode_homograph",
      category: "homograph_impersonation",
      severity: "critical",
      weight: 0.82,
      correlationGroup: "homograph",
      title: "Lookalike Unicode characters (homograph attack) in domain",
      explanation: `Domain '${decodedHost}' mixes character scripts to visually imitate a trusted brand.`,
      action: "Type the official domain manually in a new browser tab instead of clicking.",
    });
    evidence.push({ indicatorId: "url_unicode_homograph", snippet: `${rawHost} -> ${decodedHost}` });
  }

  const isOfficial = OFFICIAL_DOMAINS.has(registrable) || OFFICIAL_BRAND_TLDS.has(tld);
  if (decodedHost && !isOfficial) {
    const mainLabel = skeletonAscii(registrable.split(".")[0]);
    const hostSkel = skeletonAscii(decodedHost);
    let matchedBrand = false;

    for (const brand of BRAND_ENTRIES) {
      if (brand.label.length < 4) {
        if (mainLabel === brand.label && registrable !== brand.domain) {
          indicators.push({
            id: "url_brand_typosquat",
            category: "homograph_impersonation",
            severity: "high",
            weight: 0.74,
            correlationGroup: "homograph",
            title: `Lookalike typosquat of '${brand.name}'`,
            explanation: `'${registrable}' closely mimics '${brand.domain}'.`,
            action: `Visit '${brand.domain}' directly instead.`,
          });
          evidence.push({ indicatorId: "url_brand_typosquat", snippet: registrable });
          matchedBrand = true;
          break;
        }
        continue;
      }
      const dist = levenshtein(mainLabel, brand.label);
      if (mainLabel === brand.label && registrable !== brand.domain) {
        indicators.push({
          id: "url_brand_lookalike_exact",
          category: "homograph_impersonation",
          severity: "critical",
          weight: 0.80,
          correlationGroup: "homograph",
          title: `Lookalike impersonation of ${brand.name}`,
          explanation: `'${registrable}' mimics '${brand.domain}'.`,
          action: `Do not sign in; go directly to '${brand.domain}'.`,
        });
        evidence.push({ indicatorId: "url_brand_lookalike_exact", snippet: registrable });
        matchedBrand = true;
        break;
      }
      if ((tld === "gov" || tld === "mil") && !brand.domain.endsWith(`.${tld}`)) {
        continue;
      }
      if (dist === 1 || (dist === 2 && (brand.label.length >= 7 || (isIdn && brand.label.length >= 6)))) {
        indicators.push({
          id: "url_brand_typosquat",
          category: "homograph_impersonation",
          severity: "high",
          weight: 0.72,
          correlationGroup: "homograph",
          title: `Typosquatted lookalike of ${brand.name}`,
          explanation: `'${registrable}' differs from '${brand.domain}' by ${dist} character(s).`,
          action: `Visit the official '${brand.domain}' website manually instead.`,
        });
        evidence.push({ indicatorId: "url_brand_typosquat", snippet: registrable });
        matchedBrand = true;
        break;
      }
    }

    if (!matchedBrand) {
      for (const brand of BRAND_ENTRIES) {
        if (brand.label.length >= 4 && hostSkel.includes(brand.label) && !registrable.endsWith(brand.domain)) {
          indicators.push({
            id: "url_brand_subdomain_or_hyphen",
            category: "impersonation",
            severity: "high",
            weight: 0.68,
            correlationGroup: "brand_impersonation",
            title: `Unofficial domain containing '${brand.name}'`,
            explanation: `The real owning domain is '${registrable}', not official '${brand.domain}'.`,
            action: `Do not log in; visit '${brand.domain}' directly.`,
          });
          evidence.push({ indicatorId: "url_brand_subdomain_or_hyphen", snippet: decodedHost });
          break;
        }
      }
    }
  }

  if (SHORTENERS.has(registrable)) {
    indicators.push({
      id: "url_shortener_hidden_destination",
      category: "suspicious_url",
      severity: "medium",
      weight: 0.38,
      correlationGroup: "url_structure",
      title: "Shortened link hides destination",
      explanation: `'${registrable}' redirects to a hidden destination that cannot be verified offline.`,
      action: "Be cautious with unexpected shortened links.",
    });
    evidence.push({ indicatorId: "url_shortener_hidden_destination", snippet: cleaned.slice(0, 120) });
  }

  const fullPathAndHost = `${decodedHost}${parsed.pathname}`.toLowerCase();
  const hasAuthCue = AUTH_KEYWORDS.some((kw) => fullPathAndHost.includes(kw));
  if (!isOfficial && SUSPICIOUS_TLDS.has(tld)) {
    indicators.push({
      id: "url_suspicious_tld",
      category: "suspicious_url",
      severity: hasAuthCue ? "high" : "medium",
      weight: hasAuthCue ? 0.58 : 0.34,
      correlationGroup: "url_structure",
      title: `Low-reputation top-level domain '.${tld}'`,
      explanation: `The '.${tld}' domain suffix is frequently abused in short-lived scam campaigns.`,
      action: "Verify the organization's real website independently.",
    });
    evidence.push({ indicatorId: "url_suspicious_tld", snippet: decodedHost });
  }
}

function scoreWithCorrelationDamping(indicators) {
  if (indicators.length === 0) return 0.0;
  const severityFloor = { low: 0.0, medium: 0.0, high: 45.0, critical: 72.0 };
  const rank = { low: 1, medium: 2, high: 3, critical: 4 };
  let highestSeverity = "low";

  const groups = new Map();
  for (const ind of indicators) {
    if (rank[ind.severity] > rank[highestSeverity]) highestSeverity = ind.severity;
    const key = `${ind.category}:${ind.correlationGroup || ind.category}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(ind.weight);
  }

  let survival = 1.0;
  for (const weights of groups.values()) {
    weights.sort((a, b) => b - a);
    weights.forEach((w, idx) => {
      const effective = idx === 0 ? w : w * 0.65;
      survival *= 1 - Math.max(0, Math.min(0.95, effective));
    });
  }

  const base = Math.max(100 * (1 - survival), severityFloor[highestSeverity]);
  return Math.round(Math.min(100, base) * 10) / 10;
}

export function analyzeInput({ text = "", url = "" }) {
  const rawText = String(text || "").slice(0, 50_000);
  const rawUrl = String(url || "").trim().slice(0, 2_048);
  const indicators = [];
  const evidence = [];
  const seenIds = new Set();

  if (rawText.trim()) {
    const deobf = rawText.replace(/[\u200b-\u200d\ufeff\u2060]/g, "");
    for (const rule of COMPILED_RULES) {
      if (rule.negativePatterns.some((g) => g.test(deobf))) continue;
      for (const pat of rule.patterns) {
        const m = deobf.match(pat);
        if (m && !seenIds.has(rule.id)) {
          seenIds.add(rule.id);
          indicators.push({
            id: rule.id,
            category: rule.category,
            severity: rule.severity,
            weight: rule.weight,
            correlationGroup: rule.correlationGroup,
            title: rule.title,
            explanation: rule.explanation,
            action: rule.action,
          });
          evidence.push({ indicatorId: rule.id, snippet: m[0].slice(0, 180) });
          break;
        }
      }
    }
    if ((rawText.match(/[\u200b-\u200d\ufeff\u2060]/g) || []).length >= 2) {
      indicators.push({
        id: "zero_width_obfuscation",
        category: "social_engineering",
        severity: "medium",
        weight: 0.45,
        correlationGroup: "obfuscation",
        title: "Invisible zero-width character obfuscation",
        explanation: "Hidden Unicode zero-width characters were inserted to evade keyword filters.",
        action: "Treat messages using invisible formatting tricks as suspicious.",
      });
      evidence.push({ indicatorId: "zero_width_obfuscation", snippet: "Invisible zero-width chars" });
    }
    for (const extracted of extractUrls(rawText)) {
      inspectUrlOffline(extracted, indicators, evidence);
    }
  }

  if (rawUrl) {
    inspectUrlOffline(rawUrl, indicators, evidence);
  }

  const riskScore = scoreWithCorrelationDamping(indicators);
  const riskCategory =
    riskScore >= 80 ? "critical" : riskScore >= 55 ? "high" : riskScore >= 25 ? "moderate" : "low";

  const actions = [...new Set(indicators.map((i) => i.action).filter(Boolean))];
  if (actions.length === 0) {
    actions.push("Even when few risk signals are found, verify unexpected payment or login requests independently.");
  }

  return {
    riskCategory,
    riskScore,
    scoreInterpretation: "Uncalibrated heuristic risk index (0-100), NOT a calibrated probability.",
    uncertainty: {
      level: indicators.length === 0 ? "medium" : "low",
      reasons: [
        "Canonical rule engine running locally client-side without external APIs or live URL visits.",
      ],
    },
    indicators,
    supportingEvidence: evidence,
    recommendedActions: actions.slice(0, 5),
    limitations: [
      "A LOW risk rating is never a guarantee of safety.",
      "Links are analyzed purely offline without visiting the destination.",
    ],
    summary:
      indicators.length === 0
        ? "No specific scam indicators matched offline rules, but stay cautious with unexpected requests."
        : `${riskCategory.toUpperCase()} risk assessment (${indicators.length} indicator(s) detected).`,
  };
}

export function analyzeUrlLocal(rawUrl) {
  return analyzeInput({ url: rawUrl });
}

export function analyzeTextLocal(rawText) {
  return analyzeInput({ text: rawText });
}
