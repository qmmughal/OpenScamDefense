import { findSuspiciousLinks, inspectLoginFormMetadata } from "./protection.js";

/**
 * Highlight suspicious links and warn on risky login form metadata without ever reading passwords.
 */
export function applyPageProtectionDOM(doc, pageUrl, options = {}) {
  if (!doc || typeof doc.querySelectorAll !== "function") return { highlighted: 0, suspiciousForms: 0 };

  const anchors = Array.from(doc.querySelectorAll("a[href]"));
  const flagged = findSuspiciousLinks(
    anchors.map((a) => a.getAttribute("href") || ""),
    options
  );
  const flaggedSet = new Set(flagged.map((f) => f.href));
  let highlighted = 0;

  for (const anchor of anchors) {
    const href = anchor.getAttribute("href") || "";
    if (flaggedSet.has(href)) {
      anchor.setAttribute("data-osd-suspicious", "true");
      anchor.title = `OpenScamDefense warning: suspicious link destination (${href})`;
      anchor.style.outline = "2px solid #dc2626";
      anchor.style.outlineOffset = "2px";
      highlighted += 1;
    }
  }

  let suspiciousForms = 0;
  const forms = Array.from(doc.querySelectorAll("form"));
  for (const form of forms) {
    const hasPw = Boolean(form.querySelector('input[type="password"]'));
    if (!hasPw) continue;
    // Privacy invariant: NEVER access passwordInput.value
    const check = inspectLoginFormMetadata(pageUrl, {
      hasPasswordField: true,
      action: form.getAttribute("action") || pageUrl,
    });
    if (check.suspicious) {
      suspiciousForms += 1;
      form.setAttribute("data-osd-login-warning", check.reasons.join(" | "));
    }
  }
  return { highlighted, suspiciousForms };
}

/**
 * Render an accessible non-blocking warning banner when opt-in navigation protection flags a URL.
 */
export function renderWarningInterstitial(doc, assessment) {
  if (!doc || !assessment || assessment.action !== "warn_interstitial") return null;
  const banner = doc.createElement("div");
  banner.setAttribute("role", "alert");
  banner.setAttribute("data-osd-interstitial", "true");
  banner.textContent = `OpenScamDefense Warning (${assessment.riskCategory.toUpperCase()} ${assessment.riskScore}/100): ${
    assessment.summary || "Suspicious indicators detected. Verify independently before entering credentials."
  }`;
  return banner;
}
