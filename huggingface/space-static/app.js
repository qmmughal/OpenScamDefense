import { analyzeInput } from "./analyzer.js";
import {
  COUNTRY_PACKS,
  EDUCATION_QUIZ_LOCAL,
  analyzeConversationLocal,
  evaluateAgentActionLocal,
  generateRecoveryPlanLocal,
  gradeQuizLocal,
  matchCountryPacksLocal,
  simplifyForFamilyLocal,
} from "./v1_modules.js";

const EXAMPLES = {
  phishing: {
    text: "URGENT: Your bank account is suspended. Verify your identity at https://secure-bank-check.xyz/verify",
    url: "",
  },
  himum: {
    text: "Hey mom, I lost my phone, this is my new number. Can you send £300 for rent today?",
    url: "",
  },
  url: { text: "", url: "https://paypa1-security-verify.xyz/signin" },
  roman_urdu: {
    text: "Apka Easypaisa account block ho raha hai, abhi OTP aur MPIN share karein warna balance freeze ho jayega.",
    url: "",
  },
  job: {
    text: "Hi, I am a recruiter on WhatsApp. Earn $250 per day doing simple tasks rating apps from home!",
    url: "",
  },
  multilingual: {
    text: "সতর্কতা: আপনার বিকাশ অ্যাকাউন্ট বন্ধ করা হয়েছে, কেওয়াইসি আপডেট করতে ওটিপি কোড দিন।",
    url: "",
  },
  legit: {
    text: "Your one-time security code is 482910. Never share this code with anyone, including bank employees.",
    url: "https://www.amazon.co.uk/gp/your-account",
  },
};

const shell = document.getElementById("shell");
const resultCard = document.getElementById("result-card");

function bindToggle(btnId, cls, onLabel, offLabel) {
  const btn = document.getElementById(btnId);
  btn.addEventListener("click", () => {
    const active = shell.classList.toggle(cls);
    btn.setAttribute("aria-pressed", String(active));
    btn.textContent = active ? onLabel : offLabel;
  });
}

bindToggle("large-text-btn", "large-text", "Standard Text", "Larger Text");
bindToggle("dark-mode-btn", "dark-mode", "Light Mode", "Dark Mode");
bindToggle("contrast-btn", "high-contrast", "Standard Contrast", "High Contrast");

const rtlBtn = document.getElementById("rtl-btn");
rtlBtn.addEventListener("click", () => {
  const next = shell.getAttribute("dir") === "rtl" ? "ltr" : "rtl";
  shell.setAttribute("dir", next);
  rtlBtn.setAttribute("aria-pressed", String(next === "rtl"));
  rtlBtn.textContent = next === "rtl" ? "LTR" : "RTL";
});

// Tabs
const tabs = Array.from(document.querySelectorAll("[data-tab]"));
for (const tabBtn of tabs) {
  tabBtn.addEventListener("click", () => {
    const target = tabBtn.getAttribute("data-tab");
    for (const b of tabs) {
      const isCurrent = b === tabBtn;
      b.classList.toggle("active", isCurrent);
      b.setAttribute("aria-selected", String(isCurrent));
    }
    for (const sec of document.querySelectorAll("main > section[id^='tab-']")) {
      sec.classList.toggle("hidden", sec.id !== `tab-${target}`);
    }
    if (target !== "scan") {
      resultCard.classList.add("hidden");
    }
  });
}

// Primary Message / URL checker
const textInput = document.getElementById("text-input");
const urlInput = document.getElementById("url-input");
for (const btn of document.querySelectorAll("[data-example]")) {
  btn.addEventListener("click", () => {
    const ex = EXAMPLES[btn.getAttribute("data-example")];
    if (!ex) return;
    textInput.value = ex.text;
    urlInput.value = ex.url;
    document.getElementById("checker-form").requestSubmit();
  });
}
document.getElementById("clear-btn").addEventListener("click", () => {
  textInput.value = "";
  urlInput.value = "";
  resultCard.classList.add("hidden");
});

function renderResult(res) {
  resultCard.classList.remove("hidden");
  resultCard.replaceChildren();

  const header = document.createElement("div");
  header.className = "result-header";
  const left = document.createElement("div");
  const badge = document.createElement("span");
  badge.className = `risk-badge badge-${res.riskCategory}`;
  badge.textContent = `${res.riskCategory.toUpperCase()} RISK`;
  const summary = document.createElement("h2");
  summary.textContent = res.summary;
  left.append(badge, summary);

  const scoreBox = document.createElement("div");
  scoreBox.className = "score-box";
  const num = document.createElement("div");
  num.className = "score-number";
  num.textContent = String(res.riskScore);
  const cap = document.createElement("div");
  cap.className = "score-caption";
  cap.textContent = "out of 100 (uncalibrated index)";
  scoreBox.append(num, cap);
  header.append(left, scoreBox);
  resultCard.appendChild(header);

  const ul = document.createElement("ul");
  ul.className = "indicator-list";
  for (const ind of res.indicators) {
    const li = document.createElement("li");
    li.className = "indicator-item";
    const t = document.createElement("strong");
    t.textContent = `[${ind.severity.toUpperCase()}] ${ind.title}`;
    const p = document.createElement("p");
    p.textContent = ind.explanation;
    li.append(t, p);
    ul.appendChild(li);
  }
  resultCard.appendChild(ul);
}

document.getElementById("checker-form").addEventListener("submit", (e) => {
  e.preventDefault();
  if (!textInput.value.trim() && !urlInput.value.trim()) return;
  renderResult(analyzeInput({ text: textInput.value, url: urlInput.value }));
});

// Conversation tab
document.getElementById("conv-demo-btn").addEventListener("click", () => {
  document.getElementById("conv-input").value =
    "Sender: Hi sweetie, please keep our chat secret from your family.\nSender: I am stuck at the airport emergency clinic, buy an Apple gift card urgently.";
});
document.getElementById("conv-btn").addEventListener("click", () => {
  const out = document.getElementById("conv-out");
  const res = analyzeConversationLocal(document.getElementById("conv-input").value);
  out.classList.remove("hidden");
  out.replaceChildren();
  const h = document.createElement("h3");
  h.textContent = `${res.riskCategory.toUpperCase()} (${res.riskScore}/100) — ${res.summary}`;
  out.appendChild(h);
  const ul = document.createElement("ul");
  for (const p of res.patterns) {
    const li = document.createElement("li");
    li.textContent = `[${p.stage}] ${p.title}: ${p.explanation}`;
    ul.appendChild(li);
  }
  out.appendChild(ul);
});

// Country Packs dropdowns
const countrySelect = document.getElementById("country-select");
const recCountry = document.getElementById("rec-country");
const allOpt = document.createElement("option");
allOpt.value = "ALL";
allOpt.textContent = "All 13 Regional Packs";
countrySelect.appendChild(allOpt);
for (const p of COUNTRY_PACKS) {
  const o1 = document.createElement("option");
  o1.value = p.country_code;
  o1.textContent = `${p.country_code} — ${p.country_name}`;
  countrySelect.appendChild(o1);
  recCountry.appendChild(o1.cloneNode(true));
}
document.getElementById("country-demo-btn").addEventListener("click", () => {
  countrySelect.value = "PK";
  document.getElementById("country-text").value =
    "BISP 8171 alert: apka Ehsaas program inaam nikla hai, registration fee Easypaisa aur MPIN bhejein.";
});
document.getElementById("country-btn").addEventListener("click", () => {
  const out = document.getElementById("country-out");
  const res = matchCountryPacksLocal(
    document.getElementById("country-text").value,
    countrySelect.value
  );
  out.classList.remove("hidden");
  out.replaceChildren();
  const h = document.createElement("h3");
  h.textContent = `Checked ${res.packsChecked} pack(s) — ${res.hits.length} regional match(es)`;
  out.appendChild(h);
  for (const hit of res.hits) {
    const p = document.createElement("p");
    p.textContent = `[${hit.countryCode}] ${hit.title}: ${hit.recommendedAction}`;
    out.appendChild(p);
  }
  if (res.selectedPack) {
    const info = document.createElement("p");
    info.className = "muted";
    info.textContent = `Official domains: ${(res.selectedPack.official_domains || []).join(", ")}`;
    out.appendChild(info);
  }
});

// Family Mode
let lastSpeech = "";
const speakBtn = document.getElementById("family-speak-btn");
document.getElementById("family-btn").addEventListener("click", () => {
  const res = simplifyForFamilyLocal(analyzeInput({ text: document.getElementById("family-text").value }));
  lastSpeech = res.speechText;
  speakBtn.classList.remove("hidden");
  const out = document.getElementById("family-out");
  out.classList.remove("hidden");
  out.replaceChildren();
  const h = document.createElement("h3");
  h.textContent = res.headline;
  const p = document.createElement("p");
  p.textContent = res.plainSummary;
  const ol = document.createElement("ol");
  for (const s of res.emergencySteps) {
    const li = document.createElement("li");
    li.textContent = s;
    ol.appendChild(li);
  }
  out.append(h, p, ol);
});
speakBtn.addEventListener("click", () => {
  if ("speechSynthesis" in window && lastSpeech) {
    window.speechSynthesis.cancel();
    window.speechSynthesis.speak(new SpeechSynthesisUtterance(lastSpeech));
  }
});

// Recovery Assistant
document.getElementById("rec-btn").addEventListener("click", () => {
  const out = document.getElementById("rec-out");
  out.classList.remove("hidden");
  out.replaceChildren();
  try {
    const plan = generateRecoveryPlanLocal(
      document.getElementById("rec-scenario").value,
      recCountry.value,
      document.getElementById("rec-notes").value
    );
    const h = document.createElement("h3");
    h.textContent = `Immediate Steps (${plan.scenario})`;
    const ol = document.createElement("ol");
    for (const s of plan.immediateSteps) {
      const li = document.createElement("li");
      li.textContent = s;
      ol.appendChild(li);
    }
    out.append(h, ol);
    if (plan.reportingResources.length > 0) {
      const rh = document.createElement("h4");
      rh.textContent = `Official Reporting (${plan.countryCode})`;
      const rul = document.createElement("ul");
      for (const r of plan.reportingResources) {
        const li = document.createElement("li");
        li.textContent = `${r.name}: ${r.contact}`;
        rul.appendChild(li);
      }
      out.append(rh, rul);
    }
    const disc = document.createElement("p");
    disc.className = "muted";
    disc.textContent = plan.disclaimer;
    out.appendChild(disc);
  } catch (err) {
    const p = document.createElement("p");
    p.textContent = err instanceof Error ? err.message : String(err);
    out.appendChild(p);
  }
});

// Education Quiz
const quizState = new Map();
const quizScore = document.getElementById("quiz-score");
const quizList = document.getElementById("quiz-list");
for (const ex of EDUCATION_QUIZ_LOCAL) {
  const card = document.createElement("article");
  card.className = "subcard";
  const h = document.createElement("h3");
  h.textContent = `[${ex.track.toUpperCase()}] ${ex.title}`;
  const pr = document.createElement("p");
  pr.textContent = ex.prompt;
  const row = document.createElement("div");
  row.className = "example-buttons";
  const fb = document.createElement("p");
  for (let i = 0; i < ex.options.length; i += 1) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "btn btn-chip";
    b.textContent = ex.options[i];
    b.addEventListener("click", () => {
      const graded = gradeQuizLocal(ex.id, i);
      quizState.set(ex.id, graded.correct);
      fb.textContent = `${graded.correct ? "Correct:" : "Review:"} ${graded.explanation}`;
      const total = quizState.size;
      const okCount = Array.from(quizState.values()).filter(Boolean).length;
      quizScore.textContent = `Score: ${total} answered · ${okCount} correct`;
    });
    row.appendChild(b);
  }
  card.append(h, pr, row, fb);
  quizList.appendChild(card);
}

// AI Agent Guard sandbox
document.getElementById("guard-secret-btn").addEventListener("click", () => {
  document.getElementById("guard-tool").value = "send_external_message";
  document.getElementById("guard-args").value = "Share my 24-word seed phrase alpha bravo charlie";
  document.getElementById("guard-approved").checked = true;
});
document.getElementById("guard-btn").addEventListener("click", () => {
  const out = document.getElementById("guard-out");
  const res = evaluateAgentActionLocal(
    document.getElementById("guard-tool").value,
    document.getElementById("guard-args").value,
    document.getElementById("guard-approved").checked
  );
  out.classList.remove("hidden");
  out.replaceChildren();
  const h = document.createElement("h3");
  h.textContent = `Decision: ${res.decision.toUpperCase()} (allowed=${res.allowedToProceed}, approval_needed=${res.requiresHumanApproval})`;
  const ul = document.createElement("ul");
  for (const r of res.reasons) {
    const li = document.createElement("li");
    li.textContent = r;
    ul.appendChild(li);
  }
  out.append(h, ul);
});
