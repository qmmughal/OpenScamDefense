import { analyzeInput } from "./analyzer.js";

const EXAMPLES = {
  phishing: {
    text: "URGENT: Your bank account has been suspended. Verify your identity at https://secure-bank-check.xyz/verify",
    url: "",
  },
  url: {
    text: "",
    url: "https://paypa1-security-verify.xyz/signin",
  },
  job: {
    text: "Hi, I am a recruiter on WhatsApp. Earn $250 per day doing simple tasks rating apps from home!",
    url: "",
  },
  voicemail: {
    text: "This is the bank fraud department calling. Stay on the line and move your savings into a safe account immediately.",
    url: "",
  },
  legit: {
    text: "Your one-time security code is 482910. Never share this code with anyone, including bank employees.",
    url: "https://www.paypal.com/signin",
  },
};

const shell = document.getElementById("shell");
const largeTextBtn = document.getElementById("large-text-btn");
const textInput = document.getElementById("text-input");
const urlInput = document.getElementById("url-input");
const form = document.getElementById("checker-form");
const clearBtn = document.getElementById("clear-btn");
const resultCard = document.getElementById("result-card");

largeTextBtn.addEventListener("click", () => {
  const isLarge = shell.classList.toggle("large-text");
  largeTextBtn.setAttribute("aria-pressed", String(isLarge));
  largeTextBtn.textContent = isLarge ? "Standard Text Size" : "Larger Text Size";
});

for (const btn of document.querySelectorAll("[data-example]")) {
  btn.addEventListener("click", () => {
    const ex = EXAMPLES[btn.getAttribute("data-example")];
    if (!ex) return;
    textInput.value = ex.text;
    urlInput.value = ex.url;
    resultCard.classList.add("hidden");
  });
}

clearBtn.addEventListener("click", () => {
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
  left.appendChild(badge);

  const summary = document.createElement("h2");
  summary.textContent = res.summary;
  left.appendChild(summary);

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

  const actionsBox = document.createElement("div");
  actionsBox.className = "actions-box";
  const ah = document.createElement("h3");
  ah.textContent = "What You Should Do Now";
  const ol = document.createElement("ol");
  for (const act of res.recommendedActions) {
    const li = document.createElement("li");
    li.textContent = act;
    ol.appendChild(li);
  }
  actionsBox.append(ah, ol);
  resultCard.appendChild(actionsBox);

  const ih = document.createElement("h3");
  ih.textContent = "Why This May Be Suspicious";
  resultCard.appendChild(ih);

  if (res.indicators.length === 0) {
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = "No known scam indicators matched offline rules.";
    resultCard.appendChild(p);
  } else {
    const ul = document.createElement("ul");
    ul.className = "indicator-list";
    for (const ind of res.indicators) {
      const li = document.createElement("li");
      li.className = "indicator-item";
      const title = document.createElement("strong");
      title.textContent = `[${ind.severity.toUpperCase()}] ${ind.title}`;
      const exp = document.createElement("p");
      exp.textContent = ind.explanation;
      li.append(title, exp);

      const evs = res.supportingEvidence.filter((e) => e.indicatorId === ind.id);
      for (const ev of evs) {
        const code = document.createElement("code");
        code.className = "evidence-code";
        code.textContent = ev.snippet;
        li.appendChild(code);
      }
      ul.appendChild(li);
    }
    resultCard.appendChild(ul);
  }

  const lims = document.createElement("p");
  lims.className = "muted";
  lims.textContent = res.limitations.join(" ");
  resultCard.appendChild(lims);

  const exportBtn = document.createElement("button");
  exportBtn.type = "button";
  exportBtn.className = "btn btn-secondary";
  exportBtn.textContent = "Download JSON Report";
  exportBtn.addEventListener("click", () => {
    const blob = new Blob([JSON.stringify(res, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "openscamdefense-report.json";
    a.click();
    URL.revokeObjectURL(a.href);
  });
  resultCard.appendChild(exportBtn);
}

form.addEventListener("submit", (e) => {
  e.preventDefault();
  if (!textInput.value.trim() && !urlInput.value.trim()) {
    return;
  }
  const result = analyzeInput({ text: textInput.value, url: urlInput.value });
  renderResult(result);
});
