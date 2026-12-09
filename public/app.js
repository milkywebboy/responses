const form = document.querySelector("#audit-form");
const pathInput = document.querySelector("#path");
const runButton = document.querySelector("#run-button");
const feedback = document.querySelector("#feedback");
const resultCard = document.querySelector("#result-card");
const resultBadge = document.querySelector("#result-badge");
const emptyState = document.querySelector("#empty-state");
const reportArea = document.querySelector("#report-area");
const reportText = document.querySelector("#report-text");
const copyButton = document.querySelector("#copy-button");
const tokenStorageKey = "hiaudit-local-token";
const validToken = (value) => typeof value === "string" && /^[A-Za-z0-9_-]{43}$/.test(value);
const authorizationMessage = "Open the full URL printed by npm start to authorize this browser tab.";

// Fragments never reach the server. Remove the token from the address bar as
// soon as it has been read; retain it only for this browser tab.
let localToken = null;
const fragment = window.location.hash;
if (fragment) {
  const candidate = new URLSearchParams(fragment.slice(1)).get("token");
  history.replaceState(history.state, "", window.location.pathname + window.location.search);
  if (validToken(candidate)) localToken = candidate;
  try {
    if (localToken) sessionStorage.setItem(tokenStorageKey, localToken);
    else sessionStorage.removeItem(tokenStorageKey);
  } catch { /* The in-memory token still works if browser storage is disabled. */ }
} else {
  try {
    const saved = sessionStorage.getItem(tokenStorageKey);
    if (validToken(saved)) localToken = saved;
  } catch { /* The user can reopen the startup URL. */ }
}

function setFeedback(message, isError = false) {
  feedback.textContent = message;
  feedback.classList.toggle("error", isError);
}

async function checkSetup() {
  if (!localToken) {
    setFeedback(authorizationMessage, true);
    return;
  }
  try {
    const response = await fetch("/api/status");
    if (!response.ok) throw new Error("Could not check setup.");
    const status = await response.json();
    const missing = [];
    if (!status.hiaudit) missing.push("Hi AUDIT API key");
    if (!status.openai) missing.push("OpenAI API key");
    if (!status.agent) missing.push("Hi AUDIT Agent installation");
    if (missing.length) {
      setFeedback(`Setup needed: ${missing.join(", ")}. See the README to get started.`, true);
    }
  } catch {
    setFeedback("Could not check setup. Please make sure the local server is running.", true);
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!localToken) {
    setFeedback(authorizationMessage, true);
    return;
  }
  const path = pathInput.value;
  if (!path.trim()) {
    setFeedback("Enter a project path to start your review.", true);
    pathInput.focus();
    return;
  }
  runButton.disabled = true;
  runButton.querySelector("span").textContent = "Review in progress…";
  resultCard.setAttribute("aria-busy", "true");
  resultBadge.textContent = "IN PROGRESS";
  resultBadge.className = "result-badge";
  reportArea.hidden = true;
  emptyState.hidden = false;
  emptyState.querySelector("h3").textContent = "Reviewing your project.";
  emptyState.querySelector("p").textContent = "This may take a few minutes. Keep this page open.";
  setFeedback("Running Hi AUDIT and preparing a Responses Multi-agent beta review. This can take a few minutes.");

  try {
    const response = await fetch("/api/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Local-Token": localToken },
      body: JSON.stringify({ path }),
    });
    let data;
    try { data = await response.json(); } catch { throw new Error("The server returned an invalid response."); }
    if (response.status === 403) {
      localToken = null;
      try { sessionStorage.removeItem(tokenStorageKey); } catch { /* Storage is optional. */ }
      throw new Error(authorizationMessage);
    }
    if (!response.ok) throw new Error(typeof data.error === "string" ? data.error : "Review failed. Please try again.");
    if (typeof data.report !== "string" || !data.report.trim()) throw new Error("The review returned an empty report.");
    reportText.textContent = data.report;
    reportArea.hidden = false;
    emptyState.hidden = true;
    resultBadge.textContent = "COMPLETE";
    resultBadge.className = "result-badge complete";
    setFeedback("Review complete. Check the report for findings and next steps.");
  } catch (error) {
    resultBadge.textContent = "REVIEW FAILED";
    resultBadge.className = "result-badge error";
    emptyState.querySelector("h3").textContent = "Review couldn’t be completed.";
    emptyState.querySelector("p").textContent = "Check the message and try again.";
    setFeedback(error instanceof Error ? error.message : "Review failed. Please try again.", true);
  } finally {
    runButton.disabled = false;
    runButton.querySelector("span").textContent = "Run security review";
    resultCard.setAttribute("aria-busy", "false");
  }
});

copyButton.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(reportText.textContent);
    copyButton.textContent = "Copied";
    window.setTimeout(() => { copyButton.textContent = "Copy report"; }, 2000);
  } catch {
    copyButton.textContent = "Copy unavailable";
  }
});

checkSetup();
