"use strict";

(function () {
  var RULE_IDS = new Set([
    "R7-005_DUP_HOST", "CL_TE_SMUGGLING", "HTTP_ROUTE_BLOCKED",
    "HTTP_AUTH_BLOCKED", "HTTP_HEADER_BLOCKED",
    "REDACTION_PASS", "REDACTION_FLAGGED",
    "TOML_INVALID_BOUND", "TOML_ALLOWED", "CONTAINER_AUDIT_FLAG",
    "CONTAINER_AUDIT_PASS", "CONTAINER_AUDIT_CLEAN",
    "HTTP_200_BASELINE", "HTTP_BLOCKED"
  ]);
  var VERDICTS = new Set(["BLOCKED", "FLAGGED", "ALLOWED"]);
  var hud = document.getElementById("op-hud");
  if (!hud) return;

  var modeNode = document.getElementById("op-hud-mode");
  var visitorsNode = document.getElementById("op-hud-visitors");
  var probesNode = document.getElementById("op-hud-probes");
  var blockedNode = document.getElementById("op-hud-blocked");
  var tickerNode = document.getElementById("op-hud-ticker");
  var toggleNode = document.getElementById("op-hud-toggle");
  var live = false;
  var recent = [];
  var localCounts = { visitors: 0, probes: 0, blocked: 0 };

  function safeStorageGet(storage, key) {
    try { return storage.getItem(key); } catch (_) { return null; }
  }
  function safeStorageSet(storage, key, value) {
    try { storage.setItem(key, value); } catch (_) {}
  }
  function readInteger(key) {
    var value = Number(safeStorageGet(window.localStorage, key));
    return Number.isFinite(value) && value >= 0 ? Math.floor(value) : 0;
  }
  function writeInteger(key, value) {
    safeStorageSet(window.localStorage, key, String(value));
  }

  function render() {
    if (visitorsNode) visitorsNode.textContent = String(localCounts.visitors);
    if (probesNode) probesNode.textContent = String(localCounts.probes);
    if (blockedNode) blockedNode.textContent = String(localCounts.blocked);
    if (tickerNode) tickerNode.textContent = recent.length ? recent.slice(0, 5).join("  |  ") : "Waiting for rule events";
  }
  function setLocalMode() {
    live = false;
    if (modeNode) modeNode.textContent = "LOCAL TELEMETRY";
  }
  function setLiveMode() {
    live = true;
    if (modeNode) modeNode.textContent = "LIVE TELEMETRY";
  }
  function loadLocal() {
    localCounts.visitors = readInteger("op:visitors");
    localCounts.probes = readInteger("op:probes");
    localCounts.blocked = readInteger("op:blocked");
    render();
  }
  loadLocal();

  var collapsed = safeStorageGet(window.localStorage, "op:hud:collapsed") === "1";
  function applyCollapsed(value) {
    hud.classList.toggle("collapsed", value);
    if (toggleNode) {
      toggleNode.textContent = value ? "+" : "-";
      toggleNode.setAttribute("aria-expanded", value ? "false" : "true");
      toggleNode.setAttribute("aria-label", value ? "Expand telemetry display" : "Minimize telemetry display");
    }
  }
  applyCollapsed(collapsed);
  if (toggleNode) {
    toggleNode.addEventListener("click", function () {
      collapsed = !hud.classList.contains("collapsed");
      applyCollapsed(collapsed);
      safeStorageSet(window.localStorage, "op:hud:collapsed", collapsed ? "1" : "0");
    });
  }

  function sanitizeRuleId(detail) {
    if (!detail || typeof detail.rule !== "string") return null;
    var label = detail.rule.replace(/[^A-Z0-9_-]/g, "_").slice(0, 42);
    return RULE_IDS.has(label) ? label : null;
  }
  function sanitizeVerdict(detail) {
    if (!detail || typeof detail.verdict !== "string") return null;
    return VERDICTS.has(detail.verdict) ? detail.verdict : null;
  }
  function updateLocalEvent(ruleId, verdict) {
    localCounts.probes += 1;
    if (verdict === "BLOCKED") localCounts.blocked += 1;
    writeInteger("op:visitors", localCounts.visitors);
    writeInteger("op:probes", localCounts.probes);
    writeInteger("op:blocked", localCounts.blocked);
    var stamp = new Date().toISOString().slice(11, 16);
    recent.unshift(stamp + " " + ruleId + " " + verdict);
    recent = recent.slice(0, 5);
    render();
  }

  function isLocalHost() {
    var host = window.location.hostname.toLowerCase();
    return window.location.protocol === "file:" || host === "localhost" || host === "127.0.0.1" || host === "::1";
  }

  function timeoutController() {
    var controller = new AbortController();
    var timer = window.setTimeout(function () { controller.abort(); }, 3500);
    return { controller: controller, timer: timer };
  }

  async function postPayload(payload) {
    var request = timeoutController();
    try {
      var response = await fetch("/api/telemetry", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        cache: "no-store",
        signal: request.controller.signal
      });
      if (!response.ok) setLocalMode();
    } catch (_) {
      setLocalMode();
    } finally {
      window.clearTimeout(request.timer);
    }
  }

  async function pollTelemetry() {
    if (!live || document.visibilityState !== "visible") return;
    var request = timeoutController();
    try {
      var response = await fetch("/api/telemetry", {
        method: "GET",
        cache: "no-store",
        headers: { "Accept": "application/json" },
        signal: request.controller.signal
      });
      if (!response.ok) { setLocalMode(); return; }
      var data = await response.json();
      if (!data || data.available !== true || data.mode !== "live") { setLocalMode(); return; }
      localCounts.visitors = Number.isFinite(Number(data.visits)) ? Number(data.visits) : 0;
      localCounts.probes = Number.isFinite(Number(data.probes)) ? Number(data.probes) : 0;
      localCounts.blocked = Number.isFinite(Number(data.blocked)) ? Number(data.blocked) : 0;
      recent = Array.isArray(data.recent) ? data.recent.slice(0, 5).map(function (item) {
        if (!item || typeof item !== "object") return "";
        var rule = typeof item.ruleId === "string" && RULE_IDS.has(item.ruleId) ? item.ruleId : "";
        var verdict = typeof item.verdict === "string" && VERDICTS.has(item.verdict) ? item.verdict : "";
        var ts = typeof item.ts === "string" && /^[0-2][0-9]:[0-5][0-9]$/.test(item.ts) ? item.ts : "";
        return rule && verdict && ts ? ts + " " + rule + " " + verdict : "";
      }).filter(function (item) { return item.length > 0; }) : [];
      render();
    } catch (_) {
      setLocalMode();
    } finally {
      window.clearTimeout(request.timer);
    }
  }

  async function initLive() {
    if (isLocalHost()) { setLocalMode(); return; }
    var request = timeoutController();
    try {
      var response = await fetch("/api/telemetry", {
        method: "GET",
        cache: "no-store",
        headers: { "Accept": "application/json" },
        signal: request.controller.signal
      });
      if (!response.ok) { setLocalMode(); return; }
      var data = await response.json();
      if (!data || data.available !== true || data.mode !== "live") { setLocalMode(); return; }
      setLiveMode();
      localCounts.visitors = Number.isFinite(Number(data.visits)) ? Number(data.visits) : 0;
      localCounts.probes = Number.isFinite(Number(data.probes)) ? Number(data.probes) : 0;
      localCounts.blocked = Number.isFinite(Number(data.blocked)) ? Number(data.blocked) : 0;
      render();
      var visited = safeStorageGet(window.sessionStorage, "op:visit:pinged") === "1";
      if (!visited) {
        safeStorageSet(window.sessionStorage, "op:visit:pinged", "1");
        await postPayload({ type: "visit" });
      }
    } catch (_) {
      setLocalMode();
    } finally {
      window.clearTimeout(request.timer);
    }
  }

  window.addEventListener("optimus:arena-event", function (event) {
    var detail = event && event.detail ? event.detail : null;
    var ruleId = sanitizeRuleId(detail);
    var verdict = sanitizeVerdict(detail);
    if (!ruleId || !verdict) return;
    updateLocalEvent(ruleId, verdict);
    if (live) postPayload({ type: "probe", ruleId: ruleId, verdict: verdict });
  });

  initLive();
  window.setInterval(function () {
    if (document.visibilityState === "visible") pollTelemetry();
  }, 15000);
})();
