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
const jobStorageKey = "hiaudit-active-job";
const validToken = (value) => typeof value === "string" && /^[A-Za-z0-9_-]{43}$/.test(value);
const validJobId = (value) => typeof value === "string" && /^[A-Za-z0-9_-]{32}$/.test(value);
const authorizationMessage = "Open the full URL printed by npm start to authorize this browser tab.";
const uncertainStartMessage = "Could not confirm whether the review started. It may still be running; check before starting another review.";
const pollIntervalMs = 2000;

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

let currentJob = null;
let pollingJob = null;
let canResume = true;

function setFeedback(message, isError = false) {
  if (feedback.textContent !== message) feedback.textContent = message;
  feedback.classList.toggle("error", isError);
}

function setBusy(busy) {
  runButton.disabled = busy;
  runButton.querySelector("span").textContent = busy ? "Review in progress…" : "Run security review";
  resultCard.setAttribute("aria-busy", busy ? "true" : "false");
}

function showProgress(message) {
  setBusy(true);
  reportArea.hidden = true;
  emptyState.hidden = false;
  resultBadge.textContent = "IN PROGRESS";
  resultBadge.className = "result-badge";
  emptyState.querySelector("h3").textContent = "Reviewing your project.";
  emptyState.querySelector("p").textContent = !currentJob
    ? "Keep this tab open until the review starts."
    : canResume
      ? "You can reload this tab while the local app is running."
      : "Keep this tab open while the local app is running.";
  setFeedback(message);
}

function showError(message) {
  setBusy(false);
  reportArea.hidden = true;
  emptyState.hidden = false;
  resultBadge.textContent = "REVIEW FAILED";
  resultBadge.className = "result-badge error";
  emptyState.querySelector("h3").textContent = "Review couldn’t be completed.";
  emptyState.querySelector("p").textContent = "Check the message and try again.";
  setFeedback(message, true);
}

function saveJob(id) {
  currentJob = id;
  try {
    if (id) sessionStorage.setItem(jobStorageKey, id);
    else sessionStorage.removeItem(jobStorageKey);
  } catch { canResume = false; }
}

function forgetToken() {
  localToken = null;
  try { sessionStorage.removeItem(tokenStorageKey); } catch { /* Storage is optional. */ }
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
    if (missing.length) setFeedback(`Setup needed: ${missing.join(", ")}. See the README to get started.`, true);
  } catch {
    setFeedback("Could not check setup. Please make sure the local server is running.", true);
  }
}

async function pollJob(id) {
  if (pollingJob === id) return;
  pollingJob = id;
  showProgress("Review is running in the background. Keep the local app running.");
  try {
    while (currentJob === id && localToken) {
      let response;
      let data;
      try {
        response = await fetch(`/api/jobs/${encodeURIComponent(id)}`, {
          headers: { "X-Local-Token": localToken },
          cache: "no-store",
        });
      } catch {
        setFeedback("Waiting for the local app to reconnect. Your review may still be running.", true);
        await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
        continue;
      }
      try { data = await response.json(); }
      catch {
        showError("The local app returned an invalid response.");
        return;
      }
      if (response.status === 403) {
        forgetToken();
        showError(authorizationMessage);
        return;
      }
      if (response.status === 404) {
        saveJob(null);
        showError("This review is no longer available. The local app may have restarted; start a new review.");
        return;
      }
      if (!response.ok) {
        setFeedback("Waiting for the local app to reconnect. Your review may still be running.", true);
        await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
        continue;
      }
      if (!data || typeof data !== "object") {
        showError("The local app returned an invalid review status.");
        return;
      }
      if (data.status === "queued" || data.status === "running") {
        setFeedback(data.status === "queued" ? "Review queued. Keep the local app running." : "Review is running in the background. Keep the local app running.");
        await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
        continue;
      }
      if (data.status === "completed" && typeof data.report === "string" && data.report.trim()) {
        reportText.textContent = data.report;
        reportArea.hidden = false;
        emptyState.hidden = true;
        resultBadge.textContent = "COMPLETE";
        resultBadge.className = "result-badge complete";
        setFeedback("Review complete. Check the report for findings and next steps.");
        setBusy(false);
        return;
      }
      if (data.status === "failed") {
        showError(typeof data.error === "string" ? data.error : "Review failed. Please try again.");
        return;
      }
      showError("The local app returned an invalid review status.");
      return;
    }
  } finally {
    if (pollingJob === id) pollingJob = null;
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
  saveJob(null);
  showProgress("Starting the review. Keep the local app running.");
  try {
    let response;
    try {
      response = await fetch("/api/jobs", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Local-Token": localToken },
        body: JSON.stringify({ path }),
      });
    } catch {
      throw new Error(uncertainStartMessage);
    }
    let data;
    try { data = await response.json(); } catch { throw new Error(uncertainStartMessage); }
    if (response.status === 403) {
      forgetToken();
      throw new Error(authorizationMessage);
    }
    if (!response.ok) throw new Error(response.status >= 500 ? uncertainStartMessage : typeof data.error === "string" ? data.error : "Review failed. Please try again.");
    if (!validJobId(data.id)) throw new Error(uncertainStartMessage);
    saveJob(data.id);
    void pollJob(data.id);
  } catch (error) {
    showError(error instanceof Error ? error.message : "Review failed. Please try again.");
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

async function initialize() {
  await checkSetup();
  try {
    const saved = sessionStorage.getItem(jobStorageKey);
    if (validJobId(saved)) currentJob = saved;
    else sessionStorage.removeItem(jobStorageKey);
  } catch { /* The user can still start a new review. */ }
  if (localToken && currentJob) void pollJob(currentJob);
}

void initialize();
