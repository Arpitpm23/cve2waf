"use strict";

/* CVE2WAF browser client.
   No frameworks, no build step. All server data is rendered with textContent; only
   http(s) URLs from evidence become links. */

const PREFS_KEY = "cve2waf.prefs.v1";
const STAGES = [
  ["preflight", "Preflight", "Inputs, keys and target validation"],
  ["evidence", "Evidence", "NVD, GitHub, Nuclei, Exploit-DB"],
  ["brief", "PoC brief", "Attacker-specific technical brief"],
  ["probe", "Live probe", "Baseline and canary exploit request"],
  ["mitigability", "WAF gate", "Can a signature block it without breaking traffic?"],
  ["rule", "Rule generation", "Draft a ModSecurity v2.x rule"],
  ["self_test", "Self-test", "Attack samples match, benign samples clean"],
  ["report", "Report", "Artifacts written to the run folder"],
];
const TERMINAL_STATES = new Set(["done", "error", "cancelled"]);
const TERMINAL_EVENTS = new Set(["done", "error", "cancelled"]);
const EVENT_NAMES = [
  "job", "stage", "log", "progress", "evidence", "brief", "probe_spec", "probe",
  "mitigability", "self_test", "rule", "usage", "result", "done", "error", "cancelled",
];

const state = {
  providers: [],
  meta: null,
  runId: null,
  runState: "idle",
  terminal: false,
  source: null,
  sseErrors: 0,
  keepAliveTimer: null,
  stages: {},
  view: emptyView(),
  lastProviderId: null,
};

const dom = {};

function emptyView() {
  return {
    evidence: null,
    brief: "",
    probe: null,
    probeSpec: null,
    mitigability: null,
    selfTest: null,
    rule: null,
    usage: null,
    result: null,
    error: null,
  };
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function add(parent, ...children) {
  for (const child of children) {
    if (child) parent.append(child);
  }
  return parent;
}

function $(id) {
  return document.getElementById(id);
}

document.addEventListener("DOMContentLoaded", () => {
  cacheDom();
  bindEvents();
  buildStageList();
  boot();
});

function cacheDom() {
  dom.versionPill = $("version-pill");
  dom.runForm = $("run-form");
  dom.cve = $("cve");
  dom.testSite = $("test-site");
  dom.authorized = $("authorized");
  dom.authBox = $("auth-box");
  dom.authWarning = $("auth-warning");
  dom.provider = $("provider");
  dom.providerNote = $("provider-note");
  dom.model = $("model");
  dom.modelList = $("model-list");
  dom.modelHint = $("model-hint");
  dom.apiKey = $("api-key");
  dom.keyRequirement = $("key-requirement");
  dom.keyHint = $("key-hint");
  dom.toggleKey = $("toggle-key");
  dom.baseUrlField = $("base-url-field");
  dom.baseUrl = $("base-url");
  dom.baseUrlReq = $("base-url-req");
  dom.overrideBase = $("override-base");
  dom.overrideRow = $("override-row");
  dom.overrideBaseField = $("override-base-field");
  dom.overrideBaseUrl = $("override-base-url");
  dom.temperature = $("temperature");
  dom.maxTokens = $("max-tokens");
  dom.testConnection = $("test-connection");
  dom.connectionStatus = $("connection-status");
  dom.githubToken = $("github-token");
  dom.toggleGithub = $("toggle-github");
  dom.ruleId = $("rule-id");
  dom.probeTimeout = $("probe-timeout");
  dom.blockedStatus = $("blocked-status");
  dom.blockedMarkers = $("blocked-markers");
  dom.formError = $("form-error");
  dom.startBtn = $("start-btn");
  dom.refreshRuns = $("refresh-runs");
  dom.recentRuns = $("recent-runs");
  dom.idleView = $("idle-view");
  dom.runView = $("run-view");
  dom.runCve = $("run-cve");
  dom.runState = $("run-state");
  dom.runId = $("run-id");
  dom.cancelBtn = $("cancel-btn");
  dom.progressTrack = $("progress-track");
  dom.progressFill = $("progress-fill");
  dom.stageList = $("stage-list");
  dom.outcome = $("outcome");
  dom.resultSections = $("result-sections");
  dom.log = $("log");
  dom.clearLog = $("clear-log");
  dom.logCard = document.querySelector(".log-card");
  dom.toasts = $("toasts");
}

function bindEvents() {
  dom.runForm.addEventListener("submit", startRun);
  dom.provider.addEventListener("change", () => syncProvider(true));
  dom.toggleKey.addEventListener("click", () => toggleSecret(dom.apiKey, dom.toggleKey));
  dom.toggleGithub.addEventListener("click", () => toggleSecret(dom.githubToken, dom.toggleGithub));
  dom.overrideBase.addEventListener("change", () => {
    dom.overrideBaseField.hidden = !dom.overrideBase.checked;
  });
  dom.testConnection.addEventListener("click", testConnection);
  dom.refreshRuns.addEventListener("click", loadRecentRuns);
  dom.cancelBtn.addEventListener("click", cancelRun);
  dom.clearLog.addEventListener("click", () => {
    dom.log.replaceChildren(el("div", "log-empty", "Log cleared."));
  });
  dom.authorized.addEventListener("change", () => {
    if (dom.authorized.checked) {
      dom.authBox.classList.remove("attention");
      dom.authWarning.hidden = true;
    }
  });
  dom.testSite.addEventListener("blur", () => {
    const value = dom.testSite.value.trim();
    if (value && !/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
      dom.testSite.value = "https://" + value;
    }
  });
  dom.cve.addEventListener("blur", () => {
    dom.cve.value = dom.cve.value.trim().toUpperCase();
  });
  document.querySelectorAll(".chip[data-cve]").forEach((chip) => {
    chip.addEventListener("click", () => {
      dom.cve.value = chip.dataset.cve;
      dom.cve.focus();
    });
  });
  window.addEventListener("hashchange", () => {
    const runId = runIdFromHash();
    if (runId && runId !== state.runId) loadRunById(runId);
  });
}

/* ------------------------------------------------------------------ boot */

async function boot() {
  try {
    await loadProviders();
  } catch (error) {
    showFormError("Could not reach the CVE2WAF API. Is the server running?");
    toast(error.message, "error");
  }
  loadRecentRuns();
  const runId = runIdFromHash();
  if (runId) loadRunById(runId);
}

async function loadProviders() {
  const response = await fetch("/api/providers", { headers: { Accept: "application/json" } });
  if (!response.ok) throw new Error(`Provider list failed (HTTP ${response.status}).`);
  const data = await response.json();
  state.providers = data.providers || [];
  state.meta = data;
  if (dom.versionPill) dom.versionPill.textContent = "local";
  if (!state.providers.length) throw new Error("No providers are configured.");

  const prefs = loadPrefs();
  const select = dom.provider;
  select.replaceChildren();
  for (const provider of state.providers) {
    const option = el("option", null, provider.label);
    option.value = provider.id;
    select.append(option);
  }
  const preferred = state.providers.find((p) => p.id === prefs.provider) || state.providers[0];
  select.value = preferred.id;
  syncProvider(false);
  if (prefs.model) dom.model.value = prefs.model;
  if (Number.isFinite(prefs.temperature)) dom.temperature.value = prefs.temperature;
  if (Number.isFinite(prefs.maxTokens)) dom.maxTokens.value = prefs.maxTokens;
}

function syncProvider(resetModel) {
  const provider = currentProvider();
  if (!provider) return;

  const changed = state.lastProviderId !== provider.id;
  state.lastProviderId = provider.id;

  if (resetModel) dom.model.value = provider.default_model || "";
  if (!dom.model.value) dom.model.value = provider.default_model || "";
  dom.model.placeholder = provider.default_model || "model id";
  dom.modelList.replaceChildren();
  for (const example of provider.model_examples || []) {
    const option = document.createElement("option");
    option.value = example;
    dom.modelList.append(option);
  }
  dom.modelHint.textContent = provider.model_examples && provider.model_examples.length
    ? `Examples: ${provider.model_examples.join(" · ")}`
    : "The exact model identifier used by the selected provider.";

  renderProviderNote(provider);

  const isCustom = provider.id === "custom";
  const editable = Boolean(provider.base_url_editable);
  dom.baseUrl.required = isCustom;
  dom.baseUrlReq.hidden = !isCustom;

  if (isCustom || editable) {
    dom.baseUrlField.hidden = false;
    dom.overrideRow.hidden = true;
    dom.overrideBaseField.hidden = true;
    dom.baseUrl.placeholder = isCustom
      ? "http://localhost:1234/v1"
      : provider.base_url || "https://…/v1";
  } else {
    dom.baseUrlField.hidden = true;
    dom.overrideRow.hidden = false;
    dom.baseUrl.required = false;
    if (changed) {
      dom.overrideBase.checked = false;
      dom.overrideBaseUrl.value = "";
    }
    dom.overrideBaseUrl.placeholder = provider.base_url || "https://…/v1";
    dom.overrideBaseField.hidden = !dom.overrideBase.checked;
  }

  if (isCustom) {
    dom.baseUrl.value = dom.baseUrl.value || "";
  } else if (editable) {
    dom.baseUrl.value = "";
  }

  const serverKey = Boolean(provider.server_key_configured);
  if (provider.requires_key && !serverKey) {
    dom.keyRequirement.textContent = "required";
    dom.keyRequirement.classList.remove("optional");
    dom.apiKey.placeholder = "sk-…";
    dom.keyHint.textContent = "Sent only to the provider you select. It is kept in memory for this run and never written to disk.";
  } else if (provider.requires_key && serverKey) {
    dom.keyRequirement.textContent = "server key configured";
    dom.apiKey.placeholder = "Leave blank to use the server key";
    dom.keyHint.textContent = "A server-side key is configured for this provider. An entered key overrides it for this run only.";
  } else {
    dom.keyRequirement.textContent = "not required";
    dom.apiKey.placeholder = "optional";
    dom.keyHint.textContent = "This provider does not require a key. Nothing is stored.";
  }
}

function renderProviderNote(provider) {
  dom.providerNote.replaceChildren();
  const text = provider.notes || (provider.base_url ? `Endpoint: ${provider.base_url}` : "");
  if (text) dom.providerNote.append(document.createTextNode(text));
  if (provider.docs_url) {
    const url = safeUrl(provider.docs_url);
    if (url) {
      if (text) dom.providerNote.append(document.createTextNode(" "));
      const link = el("a", null, "Get a key ↗");
      link.href = url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      dom.providerNote.append(link);
    }
  }
}

function currentProvider() {
  return state.providers.find((provider) => provider.id === dom.provider.value) || state.providers[0];
}

/* ------------------------------------------------------------------ form */

function loadPrefs() {
  try {
    return JSON.parse(localStorage.getItem(PREFS_KEY) || "{}") || {};
  } catch {
    return {};
  }
}

function savePrefs(llm) {
  try {
    localStorage.setItem(PREFS_KEY, JSON.stringify({
      provider: llm.provider,
      model: llm.model,
      temperature: llm.temperature,
      maxTokens: llm.max_tokens,
    }));
  } catch {
    /* storage may be disabled */
  }
}

function collectLLM() {
  const provider = currentProvider();
  if (!provider) throw new Error("Provider list has not loaded yet.");
  const model = dom.model.value.trim();
  if (!model) throw new Error("Enter a model ID.");

  const temperature = Number.parseFloat(dom.temperature.value);
  const maxTokens = Number.parseInt(dom.maxTokens.value, 10);
  const llm = {
    provider: provider.id,
    model,
    temperature: Number.isFinite(temperature) ? Math.min(2, Math.max(0, temperature)) : 0.1,
    max_tokens: Number.isFinite(maxTokens) ? Math.min(32768, Math.max(256, maxTokens)) : 4096,
  };

  const key = dom.apiKey.value.trim();
  if (key) llm.api_key = key;

  let baseUrl = "";
  if (provider.id === "custom") {
    baseUrl = dom.baseUrl.value.trim();
    if (!baseUrl) throw new Error("A custom OpenAI-compatible provider needs a base URL.");
  } else if (provider.base_url_editable) {
    baseUrl = dom.baseUrl.value.trim();
  } else if (dom.overrideBase.checked) {
    baseUrl = dom.overrideBaseUrl.value.trim();
  }
  if (baseUrl) llm.base_url = baseUrl;
  return llm;
}

function parseStatuses() {
  return dom.blockedStatus.value
    .split(/[,\s]+/)
    .map((value) => Number.parseInt(value, 10))
    .filter((value) => Number.isFinite(value));
}

function parseMarkers() {
  return dom.blockedMarkers.value
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
}

function buildPayload() {
  const cve = dom.cve.value.trim().toUpperCase();
  if (!/^CVE-\d{4}-\d{4,}$/.test(cve)) {
    throw new Error("CVE must look like CVE-2024-3400.");
  }

  const llm = collectLLM();
  const provider = currentProvider();
  if (provider.requires_key && !provider.server_key_configured && !dom.apiKey.value.trim()) {
    throw new Error(`Enter an API key for ${provider.label}, or configure ${provider.key_env || "a server key"}.`);
  }

  const site = dom.testSite.value.trim().replace(/\/+$/, "");
  if (site) {
    let url;
    try {
      url = new URL(site);
    } catch {
      throw new Error("Test site must be a valid http(s) URL.");
    }
    if (!["http:", "https:"].includes(url.protocol)) {
      throw new Error("Test site must use http or https.");
    }
    if (url.username || url.password) {
      throw new Error("Test site URL must not contain credentials.");
    }
    if (!dom.authorized.checked) {
      dom.authBox.classList.add("attention");
      dom.authWarning.hidden = false;
      dom.authorized.focus();
      throw new Error("Confirm that you are authorised to test the supplied site.");
    }
  }

  const statuses = parseStatuses();
  if (!statuses.length) throw new Error("At least one blocked status code is required.");
  if (statuses.some((code) => code < 100 || code > 599)) {
    throw new Error("Blocked status codes must be between 100 and 599.");
  }
  const markers = parseMarkers();
  if (markers.length > 12) throw new Error("Use at most 12 blocked markers.");

  const ruleIdRaw = dom.ruleId.value.trim();
  let ruleId;
  if (ruleIdRaw) {
    ruleId = Number.parseInt(ruleIdRaw, 10);
    if (!Number.isFinite(ruleId) || ruleId < 79300 || ruleId > 79999) {
      throw new Error("Custom rule id must be in the 79300–79999 band.");
    }
  }

  const timeout = Number.parseInt(dom.probeTimeout.value, 10);
  if (!Number.isFinite(timeout) || timeout < 3 || timeout > 120) {
    throw new Error("Probe timeout must be between 3 and 120 seconds.");
  }

  const payload = {
    cve,
    llm,
    authorized: dom.authorized.checked,
    blocked_status: [...new Set(statuses)].sort((a, b) => a - b),
    blocked_markers: markers,
    probe_timeout: timeout,
  };
  if (site) payload.test_site = site;
  if (ruleId) payload.rule_id = ruleId;
  const githubToken = dom.githubToken.value.trim();
  if (githubToken) payload.github_token = githubToken;
  return payload;
}

async function startRun(event) {
  event.preventDefault();
  showFormError("");

  if (state.runId && ["queued", "running"].includes(state.runState)) {
    toast("A run is already in progress. Cancel it or wait for it to finish.", "info");
    focusRunView();
    return;
  }

  let payload;
  try {
    payload = buildPayload();
  } catch (error) {
    showFormError(error.message);
    toast(error.message, "error");
    return;
  }

  setButtonBusy(dom.startBtn, true, "Analysing…", "Start analysis");
  try {
    const response = await fetch("/api/runs", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : `HTTP ${response.status}`);
    savePrefs(payload.llm);
    resetRunView(data.run_id, payload.cve);
    history.replaceState(null, "", "#run=" + encodeURIComponent(data.run_id));
    addLog("info", `Run accepted: ${data.run_id}`);
    connect(data.run_id);
    focusRunView();
  } catch (error) {
    showFormError(error.message);
    toast(error.message, "error");
  } finally {
    setButtonBusy(dom.startBtn, false, "Analysing…", "Start analysis");
  }
}

async function testConnection() {
  dom.connectionStatus.className = "connection-status";
  dom.connectionStatus.textContent = "Connecting…";
  setButtonBusy(dom.testConnection, true, "Testing…", "Test model connection");

  let llm;
  try {
    llm = collectLLM();
  } catch (error) {
    dom.connectionStatus.className = "connection-status err";
    dom.connectionStatus.textContent = error.message;
    setButtonBusy(dom.testConnection, false, "Testing…", "Test model connection");
    return;
  }

  try {
    const response = await fetch("/api/test-connection", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ llm }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : `HTTP ${response.status}`);
    dom.connectionStatus.className = "connection-status ok";
    dom.connectionStatus.textContent = `Connected · ${data.model} · ${data.latency_ms} ms`;
    toast("Model connection works.", "success");
  } catch (error) {
    dom.connectionStatus.className = "connection-status err";
    dom.connectionStatus.textContent = error.message;
    toast(error.message, "error");
  } finally {
    setButtonBusy(dom.testConnection, false, "Testing…", "Test model connection");
  }
}

function setButtonBusy(button, busy, busyLabel, idleLabel) {
  button.disabled = busy;
  button.classList.toggle("busy", busy);
  const label = button.querySelector(".btn-label");
  if (label) label.textContent = busy ? busyLabel : idleLabel;
}

function showFormError(message) {
  dom.formError.textContent = message || "";
  dom.formError.hidden = !message;
}

function toggleSecret(input, button) {
  const showing = input.type === "text";
  input.type = showing ? "password" : "text";
  button.textContent = showing ? "Show" : "Hide";
  button.setAttribute("aria-label", showing ? "Show secret" : "Hide secret");
}

/* ------------------------------------------------------------------ runs */

function runIdFromHash() {
  const params = new URLSearchParams(window.location.hash.replace(/^#/, ""));
  return params.get("run");
}

function resetRunView(runId, cve) {
  closeSource();
  state.runId = runId;
  state.runState = "queued";
  state.terminal = false;
  state.sseErrors = 0;
  state.stages = {};
  state.view = emptyView();

  dom.idleView.hidden = true;
  dom.runView.hidden = false;
  dom.runCve.textContent = cve || "CVE";
  dom.runId.textContent = runId;
  dom.outcome.replaceChildren();
  dom.resultSections.replaceChildren();
  dom.log.replaceChildren(el("div", "log-empty", "Waiting for the run to start…"));
  dom.logCard.classList.remove("terminal");
  dom.cancelBtn.disabled = false;
  setRunState("queued");
  setProgress(0);
  buildStageList();
  startKeepAlive();
}

/* Free Render instances spin down after 15 minutes without inbound traffic. A tiny health
   request every five minutes keeps an active analysis alive without affecting the SSE stream. */
function startKeepAlive() {
  stopKeepAlive();
  state.keepAliveTimer = window.setInterval(() => {
    if (!state.runId || TERMINAL_STATES.has(state.runState)) {
      stopKeepAlive();
      return;
    }
    fetch("/api/health", { cache: "no-store" }).catch(() => {});
  }, 5 * 60 * 1000);
}

function stopKeepAlive() {
  if (state.keepAliveTimer !== null) {
    window.clearInterval(state.keepAliveTimer);
    state.keepAliveTimer = null;
  }
}

function setRunState(runState) {
  state.runState = runState;
  const elState = dom.runState;
  elState.className = "run-state";
  const labels = {
    queued: "Queued",
    running: "Running",
    reconnecting: "Reconnecting",
    done: "Completed",
    error: "Failed",
    cancelled: "Cancelled",
    idle: "Idle",
  };
  elState.textContent = labels[runState] || runState;
  elState.classList.add("state-" + runState);
  if (TERMINAL_STATES.has(runState)) {
    dom.cancelBtn.disabled = true;
    dom.logCard.classList.add("terminal");
    stopKeepAlive();
  }
}

function setProgress(value) {
  const percent = Math.max(0, Math.min(100, Number(value) || 0));
  dom.progressFill.style.width = percent + "%";
  dom.progressTrack.setAttribute("aria-valuenow", String(Math.round(percent)));
}

function buildStageList() {
  dom.stageList.replaceChildren();
  for (const [key, title, detail] of STAGES) {
    const item = el("li", "stage stage-pending");
    item.dataset.stage = key;
    const icon = el("span", "stage-icon");
    icon.setAttribute("aria-hidden", "true");
    const body = el("span", "stage-body");
    body.append(el("span", "stage-name", title));
    body.append(el("span", "stage-detail", detail));
    item.append(icon, body);
    dom.stageList.append(item);
    state.stages[key] = "pending";
  }
}

function setStage(key, status, detail) {
  const item = dom.stageList.querySelector(`[data-stage="${key}"]`);
  if (!item) return;
  state.stages[key] = status;
  item.className = "stage stage-" + status;
  const icon = item.querySelector(".stage-icon");
  icon.replaceChildren();
  if (status === "active") {
    icon.append(el("span", "mini-spin"));
  } else if (status === "done") {
    icon.textContent = "✓";
  } else if (status === "error") {
    icon.textContent = "!";
  } else if (status === "skipped") {
    icon.textContent = "–";
  }
  if (detail !== undefined && detail !== null && detail !== "") {
    item.querySelector(".stage-detail").textContent = detail;
  }
}

function hydrateStages(result) {
  const desired = {
    preflight: "done",
    evidence: "done",
    brief: "done",
    probe: result.probe ? (result.probe.verdict === "error" ? "error" : "done") : "skipped",
    mitigability: result.mitigability ? "done" : "skipped",
    rule: result.rule ? "done" : "skipped",
    self_test: result.self_test ? (result.self_test.passed ? "done" : "error") : "skipped",
    report: "done",
  };
  const details = {
    preflight: "Inputs validated",
    evidence: `${(result.evidence || []).length} item(s)`,
    brief: "Brief ready",
    probe: result.probe ? `Verdict: ${result.probe.verdict}` : "No test site",
    mitigability: result.mitigability
      ? (result.mitigability.mitigable ? "Mitigable" : "Not WAF-mitigable")
      : "Coverage already exists",
    rule: result.rule_id ? `Rule id ${result.rule_id}` : "No rule generated",
    self_test: result.self_test
      ? `${result.self_test.attacks_matched}/${result.self_test.attacks_total} attacks matched`
      : "No self-test",
    report: "Artifacts saved",
  };
  for (const [key, status] of Object.entries(desired)) {
    if (!state.stages[key] || state.stages[key] === "pending" || state.stages[key] === "active") {
      setStage(key, status, details[key]);
    }
  }
}

async function loadRunById(runId) {
  try {
    const response = await fetch(`/api/runs/${encodeURIComponent(runId)}`, {
      headers: { Accept: "application/json" },
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : `HTTP ${response.status}`);

    if (data.result) {
      showSavedRun(data);
      return;
    }
    resetRunView(runId, data.cve);
    history.replaceState(null, "", "#run=" + encodeURIComponent(runId));
    if (["queued", "running"].includes(data.state)) {
      connect(runId);
      return;
    }
    state.terminal = true;
    closeSource();
    setRunState(data.state === "cancelled" ? "cancelled" : "error");
    if (data.error) {
      state.view.error = data.error;
      renderErrorOutcome(data.error);
      addLog("error", data.error);
    }
    markStageFailure(data.state);
  } catch (error) {
    toast(error.message, "error");
  }
}

function showSavedRun(payload) {
  const result = payload.result || {};
  resetRunView(payload.run_id, payload.cve || result.cve);
  history.replaceState(null, "", "#run=" + encodeURIComponent(payload.run_id));
  state.terminal = true;
  closeSource();
  setRunState("done");
  setProgress(100);
  addLog("info", "Loaded completed run from disk.");
  applyResult(result);
  hydrateStages(result);
  dom.cancelBtn.disabled = true;
  dom.logCard.classList.add("terminal");
  focusRunView();
}

function applyResult(result) {
  state.view.result = result;
  state.view.evidence = Array.isArray(result.evidence)
    ? {
        items: result.evidence,
        counts: result.evidence_counts || {},
        errors: result.evidence_errors || [],
      }
    : (result.evidence || null);
  state.view.brief = result.poc_brief || "";
  state.view.probe = result.probe || null;
  state.view.mitigability = result.mitigability || null;
  state.view.selfTest = result.self_test || null;
  state.view.usage = result.usage || null;
  state.view.rule = result.rule
    ? {
        rule: result.rule,
        rule_id: result.rule_id,
        discriminator: result.discriminator,
        residual_fp_risk: result.residual_fp_risk,
        review_required: Boolean(result.review_required),
      }
    : null;
  if (result.cve) dom.runCve.textContent = result.cve;
  setProgress(100);
  renderOutcome(result);
  renderSections();
}

/* ------------------------------------------------------------------ SSE */

function connect(runId) {
  closeSource();
  state.runId = runId;
  state.terminal = false;
  state.sseErrors = 0;
  const source = new EventSource(`/api/runs/${encodeURIComponent(runId)}/events`);
  state.source = source;

  source.onopen = () => {
    state.sseErrors = 0;
    if (state.runState === "reconnecting") setRunState("running");
  };
  source.onerror = () => {
    if (state.terminal || !state.source) return;
    state.sseErrors += 1;
    if (state.sseErrors > 4) {
      closeSource();
      state.terminal = true;
      setRunState("error");
      state.view.error = "The live connection was lost. The server may still be running this analysis — reload it from Recent runs.";
      renderErrorOutcome(state.view.error);
      addLog("error", state.view.error);
      return;
    }
    setRunState("reconnecting");
    addLog("warn", "Live connection interrupted; reconnecting…");
  };

  for (const name of EVENT_NAMES) {
    source.addEventListener(name, (event) => {
      let data = {};
      try {
        data = JSON.parse(event.data);
      } catch {
        data = {};
      }
      handleEvent(name, data);
    });
  }
}

function closeSource() {
  if (state.source) {
    state.source.close();
    state.source = null;
  }
}

function handleEvent(name, data) {
  switch (name) {
    case "job":
      setRunState("running");
      if (data.cve) dom.runCve.textContent = data.cve;
      break;

    case "stage":
      if (data.key) setStage(data.key, data.status, data.detail);
      break;

    case "log":
      addLog(data.level || "info", data.message || "");
      break;

    case "progress":
      setProgress(data.value);
      break;

    case "evidence":
      state.view.evidence = {
        items: data.items || [],
        counts: data.counts || {},
        errors: data.errors || [],
      };
      renderSections();
      break;

    case "brief":
      state.view.brief = data.brief || "";
      renderSections();
      break;

    case "probe_spec":
      state.view.probeSpec = data.spec || null;
      break;

    case "probe":
      state.view.probe = data.probe || null;
      renderSections();
      break;

    case "mitigability":
      state.view.mitigability = data.assessment || null;
      renderSections();
      break;

    case "self_test":
      state.view.selfTest = data.self_test || null;
      renderSections();
      break;

    case "rule":
      state.view.rule = {
        rule: data.rule || "",
        rule_id: data.rule_id,
        discriminator: data.discriminator || "",
        residual_fp_risk: data.residual_fp_risk || "",
        review_required: Boolean(data.review_required),
      };
      if (data.self_test) state.view.selfTest = data.self_test;
      renderSections();
      break;

    case "usage":
      state.view.usage = { stages: data.stages || [], totals: data.totals || {} };
      renderSections();
      break;

    case "result":
      if (data.result) {
        applyResult(data.result);
        hydrateStages(data.result);
      }
      break;

    case "done":
      state.terminal = true;
      closeSource();
      setRunState("done");
      setProgress(100);
      markLogTerminal();
      addLog("info", `Run finished${data.outcome ? `: ${data.outcome}` : "."}`);
      loadRecentRuns();
      break;

    case "error": {
      state.terminal = true;
      closeSource();
      setRunState("error");
      markStageFailure("error");
      state.view.error = data.message || "The run failed.";
      renderErrorOutcome(state.view.error);
      addLog("error", state.view.error);
      markLogTerminal();
      loadRecentRuns();
      break;
    }

    case "cancelled":
      state.terminal = true;
      closeSource();
      setRunState("cancelled");
      markStageFailure("cancelled");
      renderCancelledOutcome();
      addLog("warn", data.message || "Run cancelled.");
      markLogTerminal();
      loadRecentRuns();
      break;

    default:
      break;
  }
}

function markStageFailure(mode) {
  const status = mode === "cancelled" ? "skipped" : "error";
  const active = Object.entries(state.stages).find(([, value]) => value === "active");
  if (active) {
    setStage(active[0], status);
    return;
  }
  const pending = Object.entries(state.stages).find(([, value]) => value === "pending");
  if (pending) setStage(pending[0], status);
}

function markLogTerminal() {
  dom.logCard.classList.add("terminal");
  dom.cancelBtn.disabled = true;
}

async function cancelRun() {
  if (!state.runId || state.terminal) return;
  dom.cancelBtn.disabled = true;
  try {
    const response = await fetch(`/api/runs/${encodeURIComponent(state.runId)}/cancel`, { method: "POST" });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : `HTTP ${response.status}`);
    addLog("warn", "Cancellation requested…");
  } catch (error) {
    dom.cancelBtn.disabled = false;
    toast(error.message, "error");
  }
}

function addLog(level, message) {
  const normalized = ["info", "warn", "error"].includes(level) ? level : "info";
  const empty = dom.log.querySelector(".log-empty");
  if (empty) empty.remove();

  const nearBottom = dom.log.scrollHeight - dom.log.scrollTop - dom.log.clientHeight < 90;
  const line = el("div", "log-line level-" + normalized);
  const now = new Date();
  const time = [now.getHours(), now.getMinutes(), now.getSeconds()]
    .map((part) => String(part).padStart(2, "0"))
    .join(":");
  line.append(el("span", "log-time", time));
  line.append(el("span", "log-level", normalized));
  line.append(el("span", "log-msg", String(message)));
  dom.log.append(line);

  while (dom.log.children.length > 600) dom.log.firstElementChild.remove();
  if (nearBottom) dom.log.scrollTop = dom.log.scrollHeight;
}

/* ------------------------------------------------------------------ recent runs */

async function loadRecentRuns() {
  try {
    const response = await fetch("/api/runs", { headers: { Accept: "application/json" } });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    renderRecentRuns(await response.json());
  } catch (error) {
    dom.recentRuns.replaceChildren(el("p", "empty-note", "Could not load recent runs."));
  }
}

function renderRecentRuns(data) {
  const live = (data.live || []).map((item) => ({ ...item, live: true }));
  const recent = (data.recent || []).map((item) => ({ ...item, live: false }));
  const seen = new Set();
  const items = [];
  for (const item of [...live, ...recent]) {
    const id = item.id || item.run_id;
    if (!id || seen.has(id)) continue;
    seen.add(id);
    items.push({ ...item, id });
  }

  if (!items.length) {
    dom.recentRuns.replaceChildren(el("p", "empty-note", "No runs yet. Start with a CVE above."));
    return;
  }

  dom.recentRuns.replaceChildren();
  for (const item of items) {
    const button = el("button", "recent-item");
    button.type = "button";
    const running = item.live && ["queued", "running"].includes(item.state);
    const dotClass = running ? "running" : (item.outcome || item.state || "");
    const dot = el("span", "recent-dot " + dotClass);
    const main = el("span", "recent-main");
    main.append(el("span", "recent-cve", item.cve || "CVE"));
    const outcomeText = running
      ? "Running…"
      : item.outcome_label || item.outcome || item.state || "Saved";
    main.append(el("span", "recent-outcome", `${outcomeText} · ${item.model || "unknown model"}`));
    const time = el("span", "recent-time", relativeTime(item.finished_at || item.updated_at || item.created_at));
    button.append(dot, main, time);

    if (running) {
      button.addEventListener("click", () => {
        resetRunView(item.id, item.cve);
        history.replaceState(null, "", "#run=" + encodeURIComponent(item.id));
        connect(item.id);
        focusRunView();
      });
    } else {
      button.addEventListener("click", () => loadRunById(item.id));
    }
    dom.recentRuns.append(button);
  }
}

function relativeTime(iso) {
  if (!iso) return "";
  const then = new Date(iso).getTime();
  if (!Number.isFinite(then)) return "";
  const seconds = Math.max(0, Math.floor((Date.now() - then) / 1000));
  if (seconds < 60) return "just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d ago`;
  return new Date(then).toLocaleDateString();
}

/* ------------------------------------------------------------------ outcome */

function renderOutcome(result) {
  const outcome = result.outcome || "error";
  const card = el("div", `outcome outcome-${outcome}`);
  const iconMap = { rule: "✓", coverage: "✓", not_mitigable: "!", error: "×" };
  const icon = el("div", "outcome-icon", iconMap[outcome] || "·");
  const body = el("div", "outcome-body");
  body.append(el("div", "outcome-kicker", "Outcome"));
  body.append(el("h2", null, result.outcome_label || outcome));
  body.append(el("p", null, result.summary || ""));
  if (outcome === "rule" && result.review_required) {
    body.append(el("span", "badge badge-warn", "Automated self-test requires review"));
  }
  const nextMap = {
    rule: "Next: deploy in SecRuleEngine DetectionOnly, replay real traffic, then enforce when the audit log is clean.",
    coverage: "Next: confirm the block came from the WAF rather than an auth wall, upstream proxy or network appliance.",
    not_mitigable: "Next: fix this in the application layer. A signature that cannot separate abuse from normal use would break real users.",
    error: "Next: check the live log, run the model connection test, and retry. A partial report is not written for failed runs.",
  };
  if (nextMap[outcome]) body.append(el("p", "risk-line", nextMap[outcome]));
  card.append(icon, body);
  dom.outcome.replaceChildren(card);
}

function renderErrorOutcome(message) {
  const card = el("div", "outcome outcome-error");
  const body = el("div", "outcome-body");
  body.append(el("div", "outcome-kicker", "Outcome"));
  body.append(el("h2", null, "Run failed"));
  body.append(el("p", null, message || "The analysis could not be completed."));
  body.append(el("p", "risk-line", "Check the model key/model id with “Test model connection”, verify the CVE identifier, and confirm the test site is reachable."));
  card.append(el("div", "outcome-icon", "×"), body);
  dom.outcome.replaceChildren(card);
}

function renderCancelledOutcome() {
  const card = el("div", "outcome outcome-cancelled");
  const body = el("div", "outcome-body");
  body.append(el("div", "outcome-kicker", "Outcome"));
  body.append(el("h2", null, "Run cancelled"));
  body.append(el("p", null, "The run was stopped before a report was produced. Adjust the inputs and start again."));
  card.append(el("div", "outcome-icon", "–"), body);
  dom.outcome.replaceChildren(card);
}

/* ------------------------------------------------------------------ result sections */

function renderSections() {
  const fragment = document.createDocumentFragment();

  if (state.view.rule && state.view.rule.rule) {
    fragment.append(renderRuleSection(state.view.rule));
  }
  if (state.view.mitigability) {
    fragment.append(renderMitigabilitySection(state.view.mitigability));
  }
  if (state.view.probe) {
    fragment.append(renderProbeSection(state.view.probe));
  }
  if (state.view.selfTest) {
    fragment.append(renderSelfTestSection(state.view.selfTest));
  }
  if (state.view.brief) {
    fragment.append(renderBriefSection(state.view.brief));
  }
  if (state.view.evidence && (state.view.evidence.items || []).length) {
    fragment.append(renderEvidenceSection(state.view.evidence));
  }
  if (state.view.usage && (state.view.usage.stages || []).length) {
    fragment.append(renderUsageSection(state.view.usage));
  }
  if (state.view.result && state.view.result.files) {
    fragment.append(renderArtifactsSection(state.view.result));
  }

  if (!fragment.childNodes.length) {
    const empty = resultCard("Results", null);
    empty.body.append(el("p", "empty-result", "Results appear here as each stage completes. The live log below shows the pipeline's progress."));
    fragment.append(empty.card);
  }
  dom.resultSections.replaceChildren(fragment);
}

function resultCard(title, badgeText, badgeClass) {
  const card = el("section", "card result-card");
  const head = el("div", "result-head");
  const titleWrap = el("div", "result-title");
  titleWrap.append(el("h2", null, title));
  if (badgeText) titleWrap.append(el("span", "badge " + (badgeClass || ""), badgeText));
  head.append(titleWrap);
  const body = el("div", "result-body");
  card.append(head, body);
  return { card, head, body };
}

function appendKV(container, rows) {
  const grid = el("div", "kv-grid");
  for (const row of rows) {
    if (!row || row.value === undefined || row.value === null || row.value === "") continue;
    const kv = el("div", "kv");
    kv.append(el("span", "k", row.key));
    const value = el("span", "v" + (row.mono ? " mono" : ""));
    if (row.node) value.append(row.node);
    else value.textContent = String(row.value);
    kv.append(value);
    grid.append(kv);
  }
  container.append(grid);
  return grid;
}

/* ------------------------------------------------------------------ rule */

function renderRuleSection(rule) {
  const review = rule.review_required;
  const section = resultCard(
    "Proposed ModSecurity rule",
    review ? "review required" : "passed self-test",
    review ? "badge-warn" : "badge-ok"
  );

  const toolbar = el("div", "rule-toolbar");
  const copyButton = el("button", "btn btn-ghost", "Copy rule");
  copyButton.type = "button";
  copyButton.addEventListener("click", async () => {
    const copied = await copyText(rule.rule);
    toast(copied ? "Rule copied to clipboard." : "Could not copy the rule.", copied ? "success" : "error");
  });
  toolbar.append(copyButton);

  const files = state.view.result && state.view.result.files;
  if (files && files.rule) {
    const link = el("a", "btn btn-ghost", "Download .conf");
    link.href = artifactUrl(files.rule);
    link.download = files.rule;
    toolbar.append(link);
  }
  section.head.append(toolbar);

  if (review) {
    const banner = el("div", "review-banner");
    banner.append(el("span", null, "!"));
    const text = el("div");
    text.append(el("strong", null, "Review required. "));
    text.append(document.createTextNode(
      "The automated benign/attack sample test did not fully pass. Inspect the self-test below before deploying this rule."
    ));
    banner.append(text);
    section.body.append(banner);
  }

  const pre = el("pre", "rule-code");
  pre.append(el("code", null, rule.rule));
  section.body.append(pre);

  appendKV(section.body, [
    { key: "Rule id", value: rule.rule_id, mono: true },
    { key: "Automated test", value: review ? "Review required" : "Attack matched, benign clean" },
    { key: "Discriminator", value: rule.discriminator || "not reported" },
    { key: "Residual false-positive risk", value: rule.residual_fp_risk || "not reported" },
  ]);

  section.body.append(el(
    "p",
    "risk-line",
    "Deploy with SecRuleEngine DetectionOnly first. Replay production traffic or a staging crawl, review the audit log, then enforce. Do not remove endpoint scoping without re-running the self-test."
  ));
  return section.card;
}

/* ------------------------------------------------------------------ mitigability */

function renderMitigabilitySection(assessment) {
  const mitigable = Boolean(assessment.mitigable);
  const section = resultCard(
    "WAF-mitigability assessment",
    mitigable ? "mitigable" : "not mitigable",
    mitigable ? "badge-ok" : "badge-warn"
  );
  appendKV(section.body, [
    { key: "Vulnerability class", value: assessment.vuln_class || "unknown" },
    { key: "Mitigable by signature", value: mitigable ? "yes" : "no" },
    { key: "Reason", value: assessment.reason || "not reported" },
    { key: "Discriminator hint", value: assessment.discriminator_hint || "none" },
    { key: "Residual risk", value: assessment.residual_risk || "unknown" },
  ]);
  if (!mitigable) {
    const banner = el("div", "review-banner");
    banner.append(el("span", null, "!"));
    const text = el("div");
    text.append(el("strong", null, "No rule is the correct outcome. "));
    text.append(document.createTextNode(
      "The abusive request is indistinguishable from a legitimate one at the HTTP layer. Fix the logic or access-control flaw in the application instead."
    ));
    banner.append(text);
    section.body.append(banner);
  }
  return section.card;
}

/* ------------------------------------------------------------------ probe */

function renderProbeSection(probe) {
  const verdict = probe.verdict || "error";
  const badge = {
    blocked: ["blocked · coverage exists", "badge-ok"],
    succeeded: ["succeeded · no coverage", "badge-err"],
    inconclusive: ["inconclusive", "badge-warn"],
    error: ["probe error", "badge-err"],
  }[verdict] || ["unknown", ""];
  const section = resultCard("Live PoC validation", badge[0], badge[1]);

  const attack = probe.attack_result || {};
  const baseline = probe.baseline_result || null;
  const spec = probe.request_spec || {};
  appendKV(section.body, [
    { key: "Test site", value: probe.test_site, mono: true },
    { key: "Verdict", value: probe.verdict_reason || verdict },
    {
      key: "Attack request",
      value: attack.ok
        ? `${attack.method} ${attack.url} → ${attack.status_code}`
        : `${attack.method || "?"} ${attack.url || ""} → failed`,
      mono: true,
    },
    baseline
      ? {
          key: "Baseline request",
          value: baseline.ok
            ? `${baseline.method} ${baseline.url} → ${baseline.status_code}`
            : `${baseline.method || "?"} ${baseline.url || ""} → failed`,
          mono: true,
        }
      : null,
    { key: "Baseline also blocked", value: probe.baseline_blocked ? "yes — verdict may be misleading" : "no" },
    { key: "What it tests", value: spec.what_it_tests || "not reported" },
    { key: "Risk notes", value: spec.risk_notes || "none" },
  ]);

  if (verdict === "inconclusive") {
    const banner = el("div", "review-banner");
    banner.append(el("span", null, "!"));
    let reason;
    if (!baseline) {
      reason = "The attack was blocked but no benign baseline request was recorded. Without a clean baseline this is not proof of CVE-specific coverage.";
    } else if (baseline.ok === false) {
      reason = "The attack was blocked but the benign baseline request failed. Without a successful baseline this is not proof of CVE-specific coverage.";
    } else if (probe.baseline_blocked) {
      reason = "The attack was blocked but the benign baseline was blocked too. That can be authentication, a network appliance or a WAF challenge — it is not proof of CVE-specific coverage.";
    } else {
      reason = "The attack was blocked but the benign baseline did not produce a clean comparison. This is not proof of CVE-specific coverage.";
    }
    banner.append(el("div", null, reason + " No rule was skipped on the strength of this verdict."));
    section.body.append(banner);
  }

  if (spec.attack_request) {
    section.body.append(el("h3", "test-block-title", "Request sent"));
    const pre = el("pre", "code-snippet");
    pre.textContent = requestText(spec.attack_request);
    section.body.append(pre);
  }
  if (attack.body_snippet) {
    section.body.append(el("h3", "test-block-title", "Response snippet"));
    const pre = el("pre", "code-snippet");
    pre.textContent = String(attack.body_snippet).slice(0, 1600);
    section.body.append(pre);
  }
  return section.card;
}

function requestText(request) {
  const lines = [`${request.method || "GET"} ${request.path || "/"}`];
  const headers = request.headers || {};
  for (const [name, value] of Object.entries(headers)) {
    lines.push(`${name}: ${value}`);
  }
  if (request.body) lines.push("", request.body);
  return lines.join("\n");
}

/* ------------------------------------------------------------------ self-test */

function renderSelfTestSection(test) {
  const passed = Boolean(test.passed);
  const section = resultCard(
    "False-positive self-test",
    passed ? "PASS" : "REVIEW REQUIRED",
    passed ? "badge-ok" : "badge-warn"
  );

  const stats = el("div", "stat-row");
  stats.append(
    stat(String(test.attacks_matched || 0) + "/" + String(test.attacks_total || 0), "attacks matched", test.attacks_total && test.attacks_matched === test.attacks_total ? "good" : "bad"),
    stat(String(test.benign_clean || 0) + "/" + String(test.benign_total || 0), "benign clean", test.benign_total && test.benign_clean === test.benign_total ? "good" : "bad"),
    stat(String((test.lint_warnings || []).length), "lint warnings", (test.lint_warnings || []).length ? "bad" : "good"),
    stat(String((test.unsupported_transforms || []).length), "transforms not simulated", (test.unsupported_transforms || []).length ? "bad" : "good")
  );
  section.body.append(stats);

  const attacks = test.attack_results || [];
  section.body.append(el("div", "test-block-title", "Attack samples — must match"));
  if (!attacks.length) {
    section.body.append(el("p", "empty-result", "No attack samples were supplied, so positive coverage could not be verified."));
  } else {
    const list = el("div", "sample-list");
    for (const item of attacks) {
      const sample = el("div", "sample " + (item.matched ? "pass" : "fail"));
      sample.append(el("span", "sample-mark", item.matched ? "✓" : "×"));
      const textWrap = el("span", "sample-text", item.sample);
      if (item.matches && item.matches.length) {
        textWrap.append(el("span", "sample-match", "matched " + item.matches.map((m) => `line ${m.line} (${m.operator})`).join(", ")));
      }
      sample.append(textWrap);
      list.append(sample);
    }
    section.body.append(list);
  }

  const benign = test.benign_results || [];
  section.body.append(el("div", "test-block-title", "Benign samples — must not match"));
  if (!benign.length) {
    section.body.append(el("p", "empty-result", "No benign samples were supplied. Run a DetectionOnly replay before enforcing."));
  } else {
    const list = el("div", "sample-list");
    for (const item of benign) {
      const clean = !item.matched;
      const sample = el("div", "sample " + (clean ? "pass" : "fail"));
      sample.append(el("span", "sample-mark", clean ? "✓" : "×"));
      const textWrap = el("span", "sample-text", item.sample);
      if (item.matched) {
        textWrap.append(el("span", "sample-match", "FALSE POSITIVE — matched " + (item.matches || []).map((m) => `line ${m.line}`).join(", ")));
      }
      sample.append(textWrap);
      list.append(sample);
    }
    section.body.append(list);
  }

  if ((test.lint_warnings || []).length) {
    section.body.append(el("div", "test-block-title", "Lint warnings"));
    const list = el("ul", "note-list");
    for (const warning of test.lint_warnings) list.append(el("li", null, warning));
    section.body.append(list);
  }
  if ((test.unsupported_transforms || []).length) {
    section.body.append(el("div", "test-block-title", "Transforms not simulated by the offline tester"));
    const list = el("ul", "note-list");
    for (const transform of test.unsupported_transforms) list.append(el("li", null, "t:" + transform));
    section.body.append(list);
  }
  if ((test.notes || []).length) {
    section.body.append(el("div", "test-block-title", "Notes"));
    const list = el("ul", "note-list");
    for (const note of test.notes) list.append(el("li", null, note));
    section.body.append(list);
  }
  return section.card;
}

function stat(value, label, tone) {
  const box = el("div", "stat" + (tone ? " " + tone : ""));
  box.append(el("div", "stat-value", value));
  box.append(el("div", "stat-label", label));
  return box;
}

/* ------------------------------------------------------------------ brief, evidence, usage, artifacts */

function renderBriefSection(brief) {
  const section = resultCard("PoC brief", "grounded in evidence", "badge-info");
  section.body.append(el("pre", "brief-text", brief));
  return section.card;
}

function renderEvidenceSection(evidence) {
  const items = evidence.items || [];
  const section = resultCard("Sources & evidence", null);
  section.head.querySelector(".result-title").append(el("span", "count", `${items.length} items`));

  const counts = evidence.counts || {};
  const entries = Object.entries(counts);
  if (entries.length) {
    const chips = el("div", "source-chips");
    for (const [source, count] of entries) {
      const chip = el("span", "source-chip");
      chip.append(document.createTextNode(source));
      chip.append(el("strong", null, String(count)));
      chips.append(chip);
    }
    section.body.append(chips);
  }

  const list = el("div", "evidence-list");
  for (const item of items) {
    const row = el("div", "evidence-item");
    row.append(el("span", "evidence-source", item.source || "source"));
    const url = safeUrl(item.url);
    const title = url ? el("a", "evidence-title", item.title || item.url) : el("span", "evidence-title", item.title || "");
    if (url) {
      title.href = url;
      title.target = "_blank";
      title.rel = "noopener noreferrer nofollow";
    }
    row.append(title);
    row.append(el("span", "evidence-kind", item.kind || ""));
    list.append(row);
  }
  section.body.append(list);

  if ((evidence.errors || []).length) {
    section.body.append(el("div", "test-block-title", "Source warnings"));
    const noteList = el("ul", "note-list");
    for (const warning of evidence.errors) noteList.append(el("li", null, warning));
    section.body.append(noteList);
  }
  return section.card;
}

function renderUsageSection(usage) {
  const totals = usage.totals || {};
  const section = resultCard("Model usage", `${totals.calls || 0} calls`, "badge-mono");
  const stats = el("div", "stat-row");
  const cost = totals.cost_usd;
  stats.append(
    stat(formatNumber(totals.calls || 0), "calls"),
    stat(formatNumber(totals.prompt_tokens || 0), "prompt tokens"),
    stat(formatNumber(totals.completion_tokens || 0), "completion tokens"),
    stat(cost !== null && cost !== undefined ? "$" + Number(cost).toFixed(4) : "n/a", "estimated cost")
  );
  section.body.append(stats);

  const stages = usage.stages || [];
  if (stages.length) {
    const table = el("table", "usage-table");
    const thead = el("thead");
    const headRow = el("tr");
    for (const label of ["Stage", "Model", "Prompt", "Completion", "Total", "Cost"]) {
      headRow.append(el("th", null, label));
    }
    thead.append(headRow);
    const tbody = el("tbody");
    for (const record of stages) {
      const row = el("tr");
      row.append(el("td", null, record.stage || ""));
      row.append(el("td", null, record.model || ""));
      row.append(el("td", "num", formatNumber(record.prompt_tokens || 0)));
      row.append(el("td", "num", formatNumber(record.completion_tokens || 0)));
      row.append(el("td", "num", formatNumber(record.total_tokens || 0)));
      row.append(el("td", "num", record.cost_usd !== null && record.cost_usd !== undefined ? "$" + Number(record.cost_usd).toFixed(6) : "n/a"));
      tbody.append(row);
    }
    table.append(thead, tbody);
    section.body.append(table);
  }
  return section.card;
}

function renderArtifactsSection(result) {
  const files = result.files || {};
  const labels = {
    report: "report.md",
    evidence: "evidence.txt",
    rule: "rule.conf",
    probe: "probe.json",
    result: "result.json",
    meta: "meta.json",
  };
  const section = resultCard("Artifacts", `runs/${result.run_id || state.runId}/`, "badge-mono");
  const links = el("div", "artifact-links");
  for (const [key, filename] of Object.entries(files)) {
    if (!filename) continue;
    const link = el("a", "artifact-link", labels[key] || filename);
    link.href = artifactUrl(filename);
    link.download = filename;
    links.append(link);
  }
  section.body.append(links);
  section.body.append(el(
    "p",
    "risk-line",
    "Artifacts are stored server-side in this run's directory. result.json is the machine-readable record; report.md is the human-readable report."
  ));
  return section.card;
}

function artifactUrl(filename) {
  return `/api/runs/${encodeURIComponent(state.runId)}/files/${encodeURIComponent(filename)}`;
}

/* ------------------------------------------------------------------ helpers */

function safeUrl(raw) {
  if (!raw) return null;
  try {
    const url = new URL(raw);
    return ["http:", "https:"].includes(url.protocol) ? url.href : null;
  } catch {
    return null;
  }
}

function formatNumber(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return "0";
  return new Intl.NumberFormat().format(number);
}

async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through */
  }
  try {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "");
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    document.body.append(textarea);
    textarea.select();
    const ok = document.execCommand("copy");
    textarea.remove();
    return ok;
  } catch {
    return false;
  }
}

function toast(message, kind) {
  const node = el("div", "toast " + (kind || "info"), message);
  dom.toasts.append(node);
  window.setTimeout(() => {
    node.style.opacity = "0";
    node.style.transform = "translateY(4px)";
    node.style.transition = "all .2s ease";
    window.setTimeout(() => node.remove(), 220);
  }, 5000);
}

function focusRunView() {
  if (window.matchMedia("(max-width: 980px)").matches) {
    dom.runView.scrollIntoView({ behavior: "smooth", block: "start" });
  }
}
