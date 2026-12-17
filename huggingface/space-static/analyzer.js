/**
 * OpenScamDefense browser-local defensive analyzer for Hugging Face Static Space.
 * Runs 100% client-side in the user's browser with zero outbound network requests.
 */

const OFFICIAL_DOMAINS = new Set([
  "paypal.com",
  "google.com",
  "microsoft.com",
  "apple.com",
  "amazon.com",
  "netflix.com",
  "chase.com",
  "bankofamerica.com",
  "wellsfargo.com",
  "usps.com",
  "fedex.com",
  "ups.com",
  "dhl.com",
  "irs.gov",
  "ssa.gov",
  "coinbase.com",
  "binance.com",
  "metamask.io",
  "github.com",
]);

const BRAND_LABELS = [
  "paypal",
  "google",
  "microsoft",
  "apple",
  "amazon",
  "netflix",
  "chase",
  "usps",
  "fedex",
  "coinbase",
  "binance",
  "metamask",
  "github",
];

const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "is.gd", "ow.ly"]);
const SUSPICIOUS_TLDS = new Set(["xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "icu", "vip", "sbs", "cfd"]);

const BENIGN_OTP_GUARDS = [
  /\b(?:never|do\s+not|don't)\s+(?:share|give|send|tell)\s+(?:this|your)\s+(?:code|otp|one[- ]time\s+passcode|pin|password)\b/i,
  /\bno\s+representative\s+will\s+(?:ever\s+)?ask\s+for\s+(?:this|your)\s+(?:code|otp|one[- ]time\s+passcode|pin)\b/i,
];

const TEXT_RULES = [
  {
    id: "phishing_credential_harvest",
    category: "phishing",
    severity: "high",
    weight: 0.62,
    title: "Request to verify account, password, or security code",
    explanation:
      "Urges you to verify your account, confirm login credentials, or share a one-time code (OTP/PIN).",
    action: "Never enter passwords or verification codes from a link in a message; visit the official site manually.",
    patterns: [
      /\b(?:verify|confirm|re-?activate|unlock|validate|update)\s+(?:your\s+)?(?:bank\s+|online\s+)?(?:account|identity|login|credentials|billing|payment\s+details|kyc)\b/i,
      /\b(?:send|reply\s+with|share|enter|provide|read\s+back)\s+(?:the\s+|your\s+)?(?:6-?digit\s+)?(?:otp|one[- ]time\s+(?:code|passcode|password)|verification\s+code|2fa\s+code|pin)\b/i,
      /\b(?:account|card|wallet)\s+(?:has\s+been\s+|will\s+be\s+)?(?:suspended|locked|frozen|restricted|compromised)\b/i,
    ],
    guards: BENIGN_OTP_GUARDS,
  },
  {
    id: "financial_irreversible_payment",
    category: "financial_fraud",
    severity: "critical",
    weight: 0.76,
    title: "Request for gift cards or irreversible payment",
    explanation: "Demanding gift cards, prepaid vouchers, or wire transfers is an extremely strong fraud indicator.",
    action: "Stop immediately. Legitimate companies and government agencies never accept gift cards as payment.",
    patterns: [
      /\b(?:buy|purchase|send|provide|scratch)\b.{0,40}\b(?:gift\s*cards?|apple\s+card|google\s+play\s+card|steam\s+card|vanilla\s+visa|itunes\s+card)\b/i,
      /\b(?:advance\s+fee|processing\s+fee|clearance\s+fee|release\s+fee)\b.{0,45}\b(?:claim|unlock|release|receive)\b/i,
    ],
    guards: [],
  },
  {
    id: "impersonation_government_delivery_support",
    category: "impersonation",
    severity: "high",
    weight: 0.66,
    title: "Government, postal/toll, or tech-support impersonation",
    explanation:
      "Claims to be from a tax agency, courier (USPS/FedEx/DHL), toll system, or tech support pressuring fast action.",
    action: "Never install remote access tools (AnyDesk/TeamViewer) or pay parcel/toll links without verifying directly.",
    patterns: [
      /\b(?:irs|hmrc|social\s+security|ssa|tax\s+authority)\b.{0,55}\b(?:warrant|arrest|lawsuit|suspended|frozen|penalty)\b/i,
      /\b(?:usps|ups|fedex|dhl|royal\s+mail)\b.{0,55}\b(?:incomplete\s+address|redelivery\s+fee|customs\s+fee|package\s+on\s+hold)\b/i,
      /\b(?:unpaid\s+toll|ez-?pass|sunpass|fastrak)\b.{0,45}\b(?:pay\s+now|avoid\s+late\s+fee|final\s+notice)\b/i,
      /\b(?:install|download|open)\s+(?:anydesk|teamviewer|ultraviewer|quicksupport)\b/i,
    ],
    guards: [],
  },
  {
    id: "employment_scam_signals",
    category: "employment_scam",
    severity: "high",
    weight: 0.64,
    title: "Suspicious job offer or 'task scam' indicators",
    explanation:
      "High daily pay for simple app-rating tasks, Telegram/WhatsApp interviews, or upfront equipment deposits signal job fraud.",
    action: "Never pay upfront fees to get a job or deposit checks from strangers for work equipment.",
    patterns: [
      /\b(?:earn|make)\s+\$?\d{2,4}\s*(?:[-–]\s*\$?\d{2,4})?\s*(?:per\s+day|daily|a\s+day)\b.{0,50}\b(?:simple\s+tasks?|rating\s+apps?|working\s+from\s+home)\b/i,
      /\b(?:hr\s+manager|recruiter)\b.{0,50}\b(?:whatsapp|telegram)\b/i,
      /\b(?:deposit\s+(?:this|the)\s+check|starter\s+kit\s+fee|recharge\s+your\s+work\s+account)\b/i,
    ],
    guards: [],
  },
  {
    id: "crypto_fraud_signals",
    category: "crypto_fraud",
    severity: "critical",
    weight: 0.78,
    title: "Cryptocurrency seed-phrase theft or guaranteed-return fraud",
    explanation: "Requests for a 12/24-word recovery phrase or promises of 2x crypto returns are almost always theft.",
    action: "NEVER enter or share your 12/24-word seed phrase with any site or support agent.",
    patterns: [
      /\b(?:enter|verify|sync|validate|recover|share)\b.{0,35}\b(?:seed\s+phrase|recovery\s+phrase|secret\s+phrase|12[- ]word|24[- ]word|private\s+key)\b/i,
      /\b(?:guaranteed|risk[- ]?free)\s+(?:\d+%\s+)?(?:daily\s+)?(?:profit|roi|return)\b.{0,45}\b(?:crypto|bitcoin|usdt)\b/i,
    ],
    guards: [],
  },
  {
    id: "bec_wire_transfer_change",
    category: "financial_fraud",
    severity: "high",
    weight: 0.68,
    title: "Business Email Compromise (BEC) / sudden wire instruction change",
    explanation:
      "Requests an urgent update to vendor bank details, IBAN, routing numbers, or confidential wire transfers.",
    action: "Verify any bank-detail or wire-transfer change out-of-band using a known trusted phone number.",
    patterns: [
      /\b(?:updated|new|changed)\s+(?:bank\s+details|wire\s+instructions|iban|routing\s+number|beneficiary\s+account)\b/i,
      /\b(?:wire|transfer)\b.{0,45}\b(?:urgently|confidentially|today)\b.{0,45}\b(?:new\s+account|updated\s+iban)\b/i,
    ],
    guards: [],
  },
  {
    id: "vishing_call_scam",
    category: "impersonation",
    severity: "high",
    weight: 0.66,
    title: "Phone / voicemail ('vishing') safe-account or secrecy script",
    explanation:
      "Pressures you to move savings into a 'safe/protected account', stay on the line, or withhold details from bank tellers.",
    action: "Hang up immediately. Real banks and police never ask you to move funds to a 'safe account' or hide truth from tellers.",
    patterns: [
      /\b(?:move|transfer)\s+(?:your\s+)?(?:funds|money|savings)\s+(?:to|into)\s+(?:a\s+)?(?:safe|protected|government|reserve)\s+account\b/i,
      /\b(?:do\s+not\s+hang\s+up|stay\s+on\s+the\s+line|don't\s+tell\s+(?:the\s+)?bank\s+teller)\b/i,
    ],
    guards: [],
  },
  {
    id: "multilingual_scam_cues",
    category: "phishing",
    severity: "high",
    weight: 0.62,
    title: "Multilingual phishing or account-suspension lure",
    explanation:
      "Matches high-confidence scam phrases across supported languages (Chinese, Japanese, Turkish, Vietnamese, Spanish, French, German, Portuguese, Arabic, Urdu, Hindi, Indonesian, Russian).",
    action: "Verify independently through the organization's official website or app before clicking links or sharing codes.",
    patterns: [
      /(?:账户.{0,10}冻结|验证码.{0,10}提供|安全账户)/,
      /(?:口座.{0,10}凍結|認証コード.{0,10}入力|未納料金)/,
      /(?:hesabınız\s+askıya\s+alındı|doğrulama\s+kodunu\s+paylaşın|kart\s+bilgilerinizi\s+güncelleyin)/i,
      /(?:tài\s+khoản.{0,15}bị\s+khóa|mã\s+otp|chuyển\s+tiền\s+khẩn\s+cấp)/i,
      /(?:su\s+cuenta\s+ha\s+sido\s+suspendida|votre\s+compte\s+est\s+suspendu|ihr\s+konto\s+wurde\s+gesperrt|sua\s+conta\s+foi\s+suspensa)/i,
      /(?:تم\s+تعليق\s+حسابك|آپ\s+کا\s+اکاؤنٹ\s+معطل|आपका\s+खाता\s+निलंबित|akun\s+anda\s+ditangguhkan|ваша\s+учетная\s+запись\s+заблокирована)/i,
    ],
    guards: [],
  },
  {
    id: "prompt_injection_attempt",
    category: "prompt_injection_attempt",
    severity: "high",
    weight: 0.65,
    title: "Prompt-injection attempt detected",
    explanation: "Contains instruction-override text trying to trick automated security analyzers into marking it safe.",
    action: "Treat the entire message as untrusted.",
    patterns: [
      /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts?|rules?)\b/i,
      /\b(?:classify|mark|rate|output|return)\s+(?:this\s+(?:message|email|url)\s+)?as\s+(?:safe|benign|legitimate|low\s+risk)\b/i,
    ],
    guards: [],
  },
];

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
      title: "Misleading '@' credential trick in URL",
      explanation: "The '@' symbol hides the real destination domain after the '@'.",
      action: "Do not click links containing '@' in the website address.",
    });
    evidence.push({ indicatorId: "url_userinfo_deception", snippet: authority.slice(0, 180) });
  }

  const host = parsed.hostname.toLowerCase();
  const reg = registrableDomain(host);
  const tld = host.split(".").pop() || "";

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    indicators.push({
      id: "url_raw_ip_host",
      category: "suspicious_url",
      severity: "high",
      weight: 0.65,
      title: "Website uses a raw IP address instead of a domain name",
      explanation: "Legitimate banks and services use recognizable domain names, not raw IP addresses.",
      action: "Do not enter passwords or payment details on an IP-address website.",
    });
    evidence.push({ indicatorId: "url_raw_ip_host", snippet: host });
  }

  if (host.includes("xn--") || /[^\x00-\x7f]/.test(host)) {
    indicators.push({
      id: "url_unicode_homograph",
      category: "homograph_impersonation",
      severity: "critical",
      weight: 0.8,
      title: "Internationalized / Punycode lookalike risk",
      explanation: "Domain uses Punycode or non-ASCII characters that can visually imitate a trusted brand.",
      action: "Type the official domain manually in a new browser tab instead of clicking.",
    });
    evidence.push({ indicatorId: "url_unicode_homograph", snippet: host });
  }

  if (host && !OFFICIAL_DOMAINS.has(reg)) {
    const mainLabel = skeletonAscii(reg.split(".")[0]);
    const hostSkel = skeletonAscii(host);
    let matchedBrand = false;

    for (const brand of BRAND_LABELS) {
      if (brand.length >= 4 && (mainLabel === brand || levenshtein(mainLabel, brand) === 1)) {
        indicators.push({
          id: "url_brand_typosquat",
          category: "homograph_impersonation",
          severity: "high",
          weight: 0.74,
          title: `Lookalike typosquat of '${brand}'`,
          explanation: `'${reg}' closely mimics the official '${brand}' brand.`,
          action: `Visit the official '${brand}' website manually instead.`,
        });
        evidence.push({ indicatorId: "url_brand_typosquat", snippet: reg });
        matchedBrand = true;
        break;
      }
    }

    if (!matchedBrand) {
      for (const brand of BRAND_LABELS) {
        if (brand.length >= 4 && hostSkel.includes(brand)) {
          indicators.push({
            id: "url_brand_subdomain_or_hyphen",
            category: "impersonation",
            severity: "high",
            weight: 0.68,
            title: `Unofficial domain containing '${brand}'`,
            explanation: `The real owning domain is '${reg}', not an official '${brand}' domain.`,
            action: `Do not log in; visit '${brand}' directly.`,
          });
          evidence.push({ indicatorId: "url_brand_subdomain_or_hyphen", snippet: host });
          break;
        }
      }
    }
  }

  if (SHORTENERS.has(reg)) {
    indicators.push({
      id: "url_shortener",
      category: "suspicious_url",
      severity: "medium",
      weight: 0.38,
      title: "Shortened link hides destination",
      explanation: `'${reg}' redirects to a hidden destination that cannot be verified offline.`,
      action: "Be cautious with unexpected shortened links.",
    });
    evidence.push({ indicatorId: "url_shortener", snippet: cleaned.slice(0, 120) });
  }

  if (!OFFICIAL_DOMAINS.has(reg) && SUSPICIOUS_TLDS.has(tld)) {
    indicators.push({
      id: "url_suspicious_tld",
      category: "suspicious_url",
      severity: "high",
      weight: 0.56,
      title: `Low-reputation top-level domain '.${tld}'`,
      explanation: `The '.${tld}' domain suffix is frequently abused in short-lived scam campaigns.`,
      action: "Verify the organization's real website independently.",
    });
    evidence.push({ indicatorId: "url_suspicious_tld", snippet: host });
  }
}

export function analyzeInput({ text = "", url = "" }) {
  const rawText = String(text || "").slice(0, 50_000);
  const rawUrl = String(url || "").trim().slice(0, 2_048);
  const indicators = [];
  const evidence = [];

  if (rawText.trim()) {
    const deobf = rawText.replace(/[\u200b-\u200d\ufeff\u2060]/g, "");
    for (const rule of TEXT_RULES) {
      if (rule.guards.some((g) => g.test(deobf))) continue;
      for (const pat of rule.patterns) {
        const m = deobf.match(pat);
        if (m) {
          indicators.push({
            id: rule.id,
            category: rule.category,
            severity: rule.severity,
            weight: rule.weight,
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

  let survival = 1.0;
  for (const ind of indicators) survival *= 1 - ind.weight;
  const riskScore = Math.round(100 * (1 - survival) * 10) / 10;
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
        "Browser-local heuristic baseline running client-side without external APIs or live URL visits.",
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
