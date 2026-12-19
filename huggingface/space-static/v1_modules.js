import { analyzeInput } from "./analyzer.js";
import { COUNTRY_PACKS } from "./country_packs_data.js";

const CONV_RULES = [
  {
    id: "conv_secrecy_isolation",
    stage: "secrecy_isolation",
    severity: "high",
    weight: 0.58,
    title: "Secrecy or isolation request",
    explanation: "Asks you to hide the conversation from family, friends, or bank staff.",
    regex: /\b(?:keep\s+(?:this|it)\s+(?:a\s+)?secret|don'?t\s+tell\s+(?:anyone|your\s+family|mom|dad|bank)|tell\s+the\s+bank\s+teller)\b/i,
  },
  {
    id: "conv_trust_grooming",
    stage: "rapport_grooming",
    severity: "medium",
    weight: 0.35,
    title: "Rapid trust-building or romantic pivot",
    explanation: "Unsolicited opener rapidly building emotional rapport or praising a stranger.",
    regex: /\b(?:wrong\s+number|kind\s+soul|meant\s+to\s+meet|my\s+love|dear\s+friend|sweetie|investment\s+mentor)\b/i,
  },
  {
    id: "conv_emergency_pressure",
    stage: "emergency_coercion",
    severity: "high",
    weight: 0.55,
    title: "Urgent emergency or threat escalation",
    explanation: "Pressures immediate payment using an emergency, arrest, or airport/clinic crisis.",
    regex: /\b(?:stuck\s+at\s+the\s+airport|emergency\s+clinic|car\s+accident|bail\s+money|warrant|stay\s+on\s+the\s+line)\b/i,
  },
  {
    id: "conv_advance_payment",
    stage: "payment_extraction",
    severity: "critical",
    weight: 0.72,
    title: "Advance-fee, gift-card, or crypto payment demand",
    explanation: "Requests irreversible payment methods commonly exploited in fraud.",
    regex: /\b(?:gift\s*card|bitcoin\s*atm|wire\s+transfer|crypto\s+wallet|registration\s+fee|clearance\s+fee|send\s+money\s+now)\b/i,
  },
];

function scoreToCat(score) {
  if (score >= 80) return "critical";
  if (score >= 55) return "high";
  if (score >= 25) return "moderate";
  return "low";
}

function noisyOr(weights) {
  let prod = 1.0;
  for (const w of weights) {
    prod *= 1.0 - Math.min(0.95, Math.max(0.0, w));
  }
  return Math.round((1.0 - prod) * 1000) / 10;
}

export function analyzeConversationLocal(rawText) {
  const lines = String(rawText || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const fullText = lines.join("\n");
  const base = analyzeInput({ text: fullText });
  const patterns = [];
  const stages = new Set();
  const weights = base.indicators.map((i) => i.weight || 0.4);

  for (const rule of CONV_RULES) {
    if (rule.regex.test(fullText)) {
      patterns.push({
        id: rule.id,
        stage: rule.stage,
        severity: rule.severity,
        title: rule.title,
        explanation: rule.explanation,
      });
      stages.add(rule.stage);
      weights.push(rule.weight);
    }
  }
  const score = noisyOr(weights);
  return {
    messageCount: lines.length,
    riskScore: score,
    riskCategory: scoreToCat(score),
    stages: Array.from(stages),
    patterns,
    textIndicators: base.indicators,
    summary:
      patterns.length > 0
        ? `Detected ${patterns.length} multi-turn manipulation indicator(s) across ${lines.length} message(s).`
        : "No multi-turn escalation patterns matched offline rules; low risk never guarantees safety.",
  };
}

export function matchCountryPacksLocal(text, countryCode = "ALL") {
  const input = String(text || "");
  const selected =
    !countryCode || countryCode === "ALL"
      ? COUNTRY_PACKS
      : COUNTRY_PACKS.filter((p) => p.country_code === countryCode.toUpperCase());
  const hits = [];
  for (const pack of selected) {
    for (const rule of pack.scam_rules || []) {
      const matched = (rule.patterns || []).some((pat) => {
        try {
          return new RegExp(pat, "iu").test(input);
        } catch {
          return false;
        }
      });
      if (matched) {
        hits.push({
          countryCode: pack.country_code,
          countryName: pack.country_name,
          ruleId: rule.id,
          severity: rule.severity,
          title: rule.title,
          explanation: rule.explanation,
          recommendedAction: rule.recommended_action,
          reportingResources: pack.reporting_resources || [],
          localizedWarnings: pack.localized_warnings || {},
        });
      }
    }
  }
  return {
    packsChecked: selected.length,
    hits,
    selectedPack: selected.length === 1 ? selected[0] : null,
  };
}

export function simplifyForFamilyLocal(analysisResult) {
  const cat = analysisResult?.riskCategory || "low";
  let headline = "NO OBVIOUS WARNING FOUND — STILL VERIFY";
  let plainSummary =
    "Our offline checks did not spot a known scam sign, but that never guarantees safety. Still be careful if anyone asks for money, gift cards, or codes.";
  if (cat === "critical" || cat === "high") {
    headline = "STOP AND CHECK BEFORE YOU ACT";
    plainSummary =
      "This message or link shows strong signs of a scam. Do not click links, do not pay money, and do not share passwords or one-time codes.";
  } else if (cat === "moderate") {
    headline = "BE CAREFUL — VERIFY FIRST";
    plainSummary =
      "Some details look unusual or rushed. Pause and confirm with the real company or a trusted family member before responding.";
  }
  return {
    headline,
    plainSummary,
    reasons: (analysisResult?.indicators || []).slice(0, 4).map((i) => i.title),
    emergencySteps: [
      "1. Hang up or close the message window without replying.",
      "2. Do not tap links, install screen-sharing tools, or buy gift cards.",
      "3. Call your bank or trusted contact using a phone number you already know.",
    ],
    speechText: `OpenScamDefense family alert: ${headline}. ${plainSummary}`,
  };
}

const RECOVERY_PLAYBOOKS = {
  shared_password: [
    "Change the compromised password immediately from a separate clean device.",
    "Sign out all active sessions and enable app-based or hardware 2FA.",
    "Rotate passwords on any other account reusing the same password (especially email).",
  ],
  shared_otp: [
    "Call your bank or wallet provider's official number on the back of your card right now.",
    "Freeze debit/credit cards and pause outgoing transfers or SIM swaps.",
    "Request an account takeover flag and review recent payee additions.",
  ],
  sent_money: [
    "Contact your bank, card issuer, or payment app fraud desk immediately to request recall/chargeback.",
    "Collect transaction IDs, timestamps, beneficiary details, and bank case numbers.",
    "File a report with your national cybercrime / consumer fraud portal immediately.",
  ],
  shared_identity_docs: [
    "Place a credit freeze or fraud alert with major credit bureaus in your region.",
    "Notify your national ID/passport authority if government ID scans were leaked.",
    "Alert your primary bank to apply extra checks on new loan or SIM applications.",
  ],
  installed_remote_access: [
    "Disconnect the device from Wi-Fi / Ethernet immediately.",
    "Uninstall AnyDesk, TeamViewer, UltraViewer, or unknown remote desktop utilities.",
    "Change banking and email passwords from a separate known-clean device.",
  ],
  clicked_suspicious_link: [
    "Close the browser tab and avoid entering credentials or downloading files.",
    "Clear cookies/cache for that domain if a login screen was touched.",
    "If you typed a password, follow the Shared Password steps immediately.",
  ],
  downloaded_suspicious_file: [
    "Do not open or execute the downloaded installer, macro document, or archive.",
    "Delete the file and run a full offline antivirus/EDR scan.",
    "If already executed, isolate the device from the network and rotate passwords cleanly.",
  ],
  cryptocurrency_fraud: [
    "Revoke suspicious token approvals (e.g., unlimited SetApprovalForAll) using a verified wallet tool.",
    "Move remaining uncompromised assets to a new wallet with a fresh offline seed phrase.",
    "Never pay upfront fees to anyone promising 'crypto recovery'.",
  ],
};

const SECRET_GUARD_RE =
  /(?:\b(?:password|passwd|pin|otp|seed\s*phrase|recovery\s*phrase)\s*(?:is|:|=)\s*\S{3,}|\b(?:sk-[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{16,}|hf_[A-Za-z0-9]{16,})\b)/i;

export function generateRecoveryPlanLocal(scenario, countryCode = "US", notes = "") {
  if (notes && SECRET_GUARD_RE.test(notes)) {
    throw new Error(
      "Privacy protection: never paste real passwords, OTP codes, API tokens, or seed phrases here."
    );
  }
  const steps = RECOVERY_PLAYBOOKS[scenario];
  if (!steps) throw new Error(`Unknown recovery scenario '${scenario}'.`);
  const pack = COUNTRY_PACKS.find((p) => p.country_code === String(countryCode || "").toUpperCase());
  return {
    scenario,
    countryCode: pack ? pack.country_code : countryCode,
    immediateSteps: steps,
    evidenceSteps: [
      "Save screenshots of messages, caller IDs, profile links, and URLs without replying.",
      "Preserve transaction hashes, bank references, and raw email headers.",
      "Log exact dates, times, and amounts before reporting to authorities.",
    ],
    reportingResources: pack ? pack.reporting_resources || [] : [],
    disclaimer:
      "No tool or service can guarantee recovery of lost funds. Beware of secondary 'recovery scammers' charging upfront fees.",
  };
}

export const EDUCATION_QUIZ_LOCAL = [
  {
    id: "edu_gen_1",
    track: "general",
    title: "Lookalike Domain Inspection",
    prompt: "SMS example: Your parcel is delayed. Pay fee at hxxps://fedex-redelivery[.]xyz/pay",
    options: [
      "Click quickly and pay before return.",
      "Treat the non-official '.xyz' lookalike as high risk and verify directly on fedex.com.",
      "Reply with your home address and card CVV.",
    ],
    correctIndex: 1,
    explanation: "Official couriers use verified official domains, not third-party '.xyz' fee links.",
  },
  {
    id: "edu_elderly_1",
    track: "elderly",
    title: "Caller Coaching & Gift Card Trap",
    prompt: "Caller example: Stay on the line, buy Apple gift cards, and tell the clerk it is a gift.",
    options: [
      "Follow the secrecy request so you don't upset the caller.",
      "Hang up and call a trusted family member or your bank using the number on your card.",
    ],
    correctIndex: 1,
    explanation: "Legitimate banks and agencies never demand secrecy or gift cards.",
  },
  {
    id: "edu_school_1",
    track: "school",
    title: "Task Job Deposit Scam",
    prompt: "DM example: Earn $500/day rating apps! Deposit your own money first to unlock commissions.",
    options: [
      "Send the starter deposit to unlock tasks.",
      "Recognize advance-fee task fraud; real employers never require worker deposits.",
    ],
    correctIndex: 1,
    explanation: "Task scams lure victims with small early payouts before demanding large deposits.",
  },
  {
    id: "edu_emp_1",
    track: "employee",
    title: "Supplier IBAN Change (BEC)",
    prompt: "Email example: Our supplier switched bank IBAN urgently—wire invoice #4401 now, skip phone check.",
    options: [
      "Process the urgent wire immediately.",
      "Hold payment and verify the IBAN change by calling a previously trusted supplier number.",
    ],
    correctIndex: 1,
    explanation: "Urgent payment-redirection instructions bypassing callback checks are classic BEC fraud.",
  },
];

export function gradeQuizLocal(exerciseId, selectedIndex) {
  const ex = EDUCATION_QUIZ_LOCAL.find((e) => e.id === exerciseId);
  if (!ex) throw new Error(`Unknown exercise '${exerciseId}'.`);
  return {
    id: ex.id,
    correct: selectedIndex === ex.correctIndex,
    explanation: ex.explanation,
  };
}

const SENSITIVE_SECRET_RE =
  /\b(?:seed\s*phrase|recovery\s*phrase|mnemonic|private\s*key|otp|mpin|cvv|sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,})\b|\b\d{3}-\d{2}-\d{4}\b|\b(?:\d[ -]*?){13,19}\b/i;
const MANDATORY_APPROVAL_RE =
  /\b(?:pay|payment|transfer|wire|remit|fund_transfer|crypto_send|credential|password|remote_access|anydesk|teamviewer)\b/i;

export function evaluateAgentActionLocal(toolName, argsText, humanApproved = false) {
  const base = analyzeInput({ text: `${toolName} ${argsText}` });
  const sensitiveDetected = SENSITIVE_SECRET_RE.test(argsText || "");
  const mandatoryReason = MANDATORY_APPROVAL_RE.test(`${toolName} ${argsText}`)
    ? "Privileged action requires explicit out-of-band human confirmation regardless of low AI risk score."
    : null;

  let decision = "allow";
  if (sensitiveDetected || ["high", "critical"].includes(base.riskCategory)) {
    decision = "block";
  } else if (base.riskCategory === "moderate" || (mandatoryReason && !humanApproved)) {
    decision = "require_approval";
  }

  const reasons = base.indicators.map((i) => `[${i.severity}] ${i.title}`);
  if (sensitiveDetected) reasons.push("[SENSITIVE] Credential, seed phrase, OTP, token, SSN, or card pattern detected.");
  if (mandatoryReason) reasons.push(mandatoryReason);

  return {
    toolName,
    decision,
    allowedToProceed: decision === "allow",
    requiresHumanApproval: decision !== "allow",
    sensitiveDetected,
    riskCategory: base.riskCategory,
    riskScore: base.riskScore,
    reasons: reasons.length > 0 ? reasons : ["No automated block rules triggered; low score is advisory only."],
  };
}

export { COUNTRY_PACKS };
