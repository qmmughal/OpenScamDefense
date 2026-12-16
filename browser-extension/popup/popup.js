import { analyzeTextLocal, analyzeUrlLocal } from "../src/local_analyzer.js";

const protectionSelect = document.getElementById("protection-level");
const checkTabBtn = document.getElementById("check-tab-btn");
const checkTextBtn = document.getElementById("check-text-btn");
const textArea = document.getElementById("selected-text");
const resultBox = document.getElementById("result-box");

function renderResult(res) {
  resultBox.classList.remove("hidden", "risk-low", "risk-moderate", "risk-high", "risk-critical");
  resultBox.classList.add(`risk-${res.riskCategory}`);
  resultBox.replaceChildren();

  const heading = document.createElement("h2");
  heading.textContent = `${res.riskCategory.toUpperCase()} (${res.riskScore}/100)`;
  resultBox.appendChild(heading);

  const summary = document.createElement("p");
  summary.textContent = res.summary;
  resultBox.appendChild(summary);

  if (res.indicators.length > 0) {
    const list = document.createElement("ul");
    for (const ind of res.indicators) {
      const li = document.createElement("li");
      li.textContent = `${ind.title}: ${ind.explanation}`;
      list.appendChild(li);
    }
    resultBox.appendChild(list);
  }

  const note = document.createElement("p");
  note.className = "disclaimer";
  note.textContent = "Low risk is never a guarantee of safety. Scores are uncalibrated heuristics.";
  resultBox.appendChild(note);
}

chrome.storage.local.get(["protectionLevel", "pendingSelectionText"], (stored) => {
  if (stored.protectionLevel) {
    protectionSelect.value = stored.protectionLevel;
  }
  if (stored.pendingSelectionText) {
    textArea.value = stored.pendingSelectionText;
    chrome.storage.local.remove(["pendingSelectionText"]);
  }
});

protectionSelect.addEventListener("change", () => {
  chrome.storage.local.set({ protectionLevel: protectionSelect.value });
});

checkTabBtn.addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const url = tab?.url || "";
  if (protectionSelect.value === "local_plus_api") {
    try {
      const resp = await fetch("http://127.0.0.1:8000/api/v1/analyze/url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, save_to_history: false }),
      });
      if (resp.ok) {
        const data = await resp.json();
        renderResult({
          riskCategory: data.risk_category,
          riskScore: data.risk_score,
          summary: data.summary,
          indicators: data.indicators || [],
        });
        return;
      }
    } catch {
      // Fall back to local offline analyzer if local API is not running
    }
  }
  renderResult(analyzeUrlLocal(url));
});

checkTextBtn.addEventListener("click", async () => {
  const text = textArea.value || "";
  if (protectionSelect.value === "local_plus_api") {
    try {
      const resp = await fetch("http://127.0.0.1:8000/api/v1/analyze/text", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text, save_to_history: false }),
      });
      if (resp.ok) {
        const data = await resp.json();
        renderResult({
          riskCategory: data.risk_category,
          riskScore: data.risk_score,
          summary: data.summary,
          indicators: data.indicators || [],
        });
        return;
      }
    } catch {
      // Fall back to local offline analyzer
    }
  }
  renderResult(analyzeTextLocal(text));
});
