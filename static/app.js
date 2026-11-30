// OWNER: Dawood
// Talk to the API in docs/CONTRACTS.md section 7.
// Security rules for the frontend:
//  - never put server data into innerHTML (XSS); use textContent / createElement
//  - send the X-CSRF-Token header on POST/PUT/PATCH/DELETE
//  - hiding buttons by role is only cosmetic; the server enforces permissions
"use strict";

const state = { user: null, csrf: null, scanId: null, scans: [], snapshots: [] };

const WRITER_ROLES = ["admin", "analyst"];
const SEVERITY_ORDER = ["critical", "high", "medium", "low"];
const STATUS_LABELS = { open: "Open", exception: "Accepted risk", remediated: "Remediated" };

// ---- small DOM helpers (all text goes through textContent) ----
const $ = (id) => document.getElementById(id);

function el(tag, props, children) {
  const node = document.createElement(tag);
  if (props) {
    for (const [key, value] of Object.entries(props)) {
      if (value === undefined || value === null || value === false) continue;
      if (key === "text") node.textContent = String(value);
      else if (key === "className") node.className = value;
      else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2), value);
      else if (key === "dataset") Object.assign(node.dataset, value);
      else node.setAttribute(key, value === true ? "" : String(value));
    }
  }
  for (const child of [].concat(children || [])) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
  return node;
}

function table(headers, rows, emptyText) {
  if (!rows.length) return el("p", { className: "empty", text: emptyText || "Nothing here yet." });
  const thead = el("thead", null, el("tr", null, headers.map((h) => el("th", { text: h }))));
  const tbody = el("tbody", null, rows);
  return el("div", { className: "table-wrap" }, el("table", null, [thead, tbody]));
}

function badge(text, cls) {
  return el("span", { className: "badge " + (cls || ""), text });
}

function fmtDate(value) {
  if (!value) return "";
  const d = new Date(value);
  return isNaN(d) ? String(value) : d.toLocaleString();
}

// The backend may return a bare list or wrap it, e.g. {"snapshots": [...]}.
function asList(data, key) {
  if (Array.isArray(data)) return data;
  if (data && Array.isArray(data[key])) return data[key];
  if (data && Array.isArray(data.items)) return data.items;
  return [];
}

function showMessage(text, kind) {
  const box = $("message");
  box.className = "message" + (kind ? " " + kind : "");
  box.textContent = text;
  box.hidden = false;
  clearTimeout(showMessage.timer);
  if (kind !== "error") showMessage.timer = setTimeout(() => { box.hidden = true; }, 5000);
}

function hideMessage() {
  $("message").hidden = true;
}

function canWrite() {
  return !!state.user && WRITER_ROLES.includes(state.user.role);
}

function isAdmin() {
  return !!state.user && state.user.role === "admin";
}

// ---- API ----
class ApiError extends Error {
  constructor(status, code, message, details) {
    super(message || code || "Request failed");
    this.status = status;
    this.code = code || "UNKNOWN";
    this.details = details;
  }
}

async function api(method, path, body) {
  method = method.toUpperCase();
  const headers = { Accept: "application/json" };
  const init = { method, headers, credentials: "same-origin" };

  if (method !== "GET" && method !== "HEAD" && state.csrf) headers["X-CSRF-Token"] = state.csrf;
  if (body instanceof FormData) {
    init.body = body; // the browser sets the multipart boundary itself
  } else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }

  let res;
  try {
    res = await fetch(path, init);
  } catch (e) {
    throw new ApiError(0, "NETWORK_ERROR", "Could not reach the server.");
  }

  const isJson = (res.headers.get("Content-Type") || "").includes("application/json");
  const data = isJson ? await res.json().catch(() => null) : null;

  if (!res.ok) {
    const err = (data && data.error) || {};
    const fallback = res.status === 413 ? "FILE_TOO_LARGE" : "HTTP_" + res.status;
    const apiErr = new ApiError(res.status, err.code || fallback, err.message || res.statusText, err.details);
    if (apiErr.code === "AUTH_REQUIRED" || apiErr.code === "SESSION_EXPIRED") handleSessionLost(apiErr);
    throw apiErr;
  }
  return data;
}

function handleSessionLost(err) {
  if (!state.user) return;
  state.user = null;
  state.csrf = null;
  startFresh(err.code === "SESSION_EXPIRED" ? "Your session expired. Please sign in again." : "Please sign in.", "error");
}

// Reload the page so nothing from the previous session (tables, open panels, the admin
// audit log, scan IDs) stays in memory or in the DOM for the next person who signs in.
// The notice is carried across the reload and shown on the login screen.
const NOTICE_KEY = "cpl-notice";

function startFresh(text, kind) {
  try {
    sessionStorage.setItem(NOTICE_KEY, JSON.stringify({ text, kind: kind || "" }));
  } catch (e) {
    // Storage unavailable (e.g. private mode): the reload still happens, just without the notice.
  }
  window.location.replace(window.location.pathname);
}

function takeNotice() {
  try {
    const raw = sessionStorage.getItem(NOTICE_KEY);
    sessionStorage.removeItem(NOTICE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch (e) {
    return null;
  }
}

// Shared error display used by every screen.
function reportError(err, context) {
  const text = (context ? context + ": " : "") + (err.message || "Something went wrong") +
    (err.code && err.code !== "UNKNOWN" ? " (" + err.code + ")" : "");
  showMessage(text, "error");
}

// ---- login ----
async function login(username, password) {
  const errBox = $("login-error");
  errBox.hidden = true;
  try {
    const data = await api("POST", "/api/auth/login", { username, password });
    state.csrf = data && data.csrf_token;
    // Prefer /me for the user details so the shape is always the same.
    const me = await api("GET", "/api/auth/me");
    state.user = { username: me.username, role: me.role };
    state.csrf = me.csrf_token || state.csrf;
    $("login-form").reset();
    hideMessage();
    showApp();
  } catch (err) {
    errBox.textContent = err.code === "RATE_LIMITED"
      ? "Too many attempts. Wait a minute and try again."
      : err.code === "INVALID_CREDENTIALS" ? "Wrong username or password." : err.message;
    errBox.hidden = false;
    $("login-password").value = "";
  }
}

async function logout() {
  try {
    await api("POST", "/api/auth/logout");
  } catch (err) {
    // Even if the server call fails we drop the local session state.
  }
  state.user = null;
  state.csrf = null;
  state.scanId = null;
  startFresh("You have been signed out.");
}

function showLogin() {
  $("app-view").hidden = true;
  $("user-box").hidden = true;
  $("login-view").hidden = false;
  $("login-username").focus();
}

function showApp() {
  $("login-view").hidden = true;
  $("app-view").hidden = false;
  $("user-box").hidden = false;
  $("user-name").textContent = state.user.username;
  $("user-role").textContent = state.user.role;

  // Cosmetic only: the server still checks the role on every request.
  document.querySelectorAll(".admin-only").forEach((n) => { n.hidden = !isAdmin(); });
  document.querySelectorAll(".writer-only").forEach((n) => { n.hidden = !canWrite(); });
  // Panels start hidden; selectTab decides which one is visible.
  selectTab("snapshots-tab");

  loadSnapshots();
  loadScans();
  if (isAdmin()) {
    loadRules();
    loadAudit();
  }
}

function selectTab(panelId) {
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.tab === panelId));
  document.querySelectorAll(".tab-panel").forEach((p) => {
    const adminBlocked = p.classList.contains("admin-only") && !isAdmin();
    p.hidden = p.id !== panelId || adminBlocked;
  });
  if (panelId === "audit-tab" && isAdmin()) loadAudit();
}

// ---- FR-1 import / FR-2 inventory ----
const MAX_UPLOAD_BYTES = 1_000_000; // mirrors config.MAX_UPLOAD_BYTES; the server re-checks

// Pydantic-style details ([{loc, msg}]) or plain strings -> readable lines.
function detailLines(details) {
  if (!details) return [];
  const list = Array.isArray(details) ? details : [details];
  return list.map((d) => {
    if (typeof d === "string") return d;
    if (d && typeof d === "object") {
      const loc = Array.isArray(d.loc) ? d.loc.join(".") : d.loc || d.field || "";
      const msg = d.msg || d.message || JSON.stringify(d);
      return loc ? loc + ": " + msg : msg;
    }
    return String(d);
  });
}

async function uploadSnapshot(file) {
  const out = clear($("upload-result"));
  if (!file) return;

  // Quick client-side checks for a nicer message; the server is the real gate.
  if (!file.name.toLowerCase().endsWith(".json")) {
    out.append(el("p", { className: "error", text: "Only .json files can be imported." }));
    return;
  }
  if (file.size > MAX_UPLOAD_BYTES) {
    out.append(el("p", { className: "error", text: "File is larger than 1 MB." }));
    return;
  }

  const form = new FormData();
  form.append("file", file);
  const button = $("upload-form").querySelector("button");
  button.disabled = true;
  try {
    const snap = await api("POST", "/api/snapshots", form);
    const count = snap && (snap.asset_count ?? (snap.assets ? snap.assets.length : undefined));
    out.append(el("p", { className: "ok-text",
      text: "Imported snapshot" + (snap && snap.account ? " for " + snap.account : "") +
            (count !== undefined ? " (" + count + " assets)." : ".") }));
    $("upload-form").reset();
    await loadSnapshots();
  } catch (err) {
    const messages = {
      UNSUPPORTED_FILE_TYPE: "Only .json files can be imported.",
      FILE_TOO_LARGE: "File is larger than 1 MB.",
      MALFORMED_JSON: "The file is not valid JSON.",
      INVALID_SNAPSHOT: "The file does not match the snapshot format.",
      DUPLICATE_SNAPSHOT: "This exact snapshot was already imported.",
      FORBIDDEN: "Your role is not allowed to import snapshots.",
    };
    out.append(el("p", { className: "error", text: (messages[err.code] || err.message) + " (" + err.code + ")" }));
    const lines = detailLines(err.details);
    if (lines.length) out.append(el("ul", { className: "error-details" }, lines.map((l) => el("li", { text: l }))));
  } finally {
    button.disabled = false;
  }
}

async function loadSnapshots() {
  const box = $("snapshots-table");
  try {
    state.snapshots = asList(await api("GET", "/api/snapshots"), "snapshots");
  } catch (err) {
    clear(box).append(el("p", { className: "error", text: "Could not load snapshots: " + err.message }));
    return;
  }
  const rows = state.snapshots.map((s) => el("tr", null, [
    el("td", { text: s.account }),
    el("td", { text: s.captured_at }),
    el("td", { text: s.asset_count ?? "" }),
    el("td", { text: s.uploaded_by ?? "" }),
    el("td", { text: fmtDate(s.uploaded_at) }),
    el("td", { className: "actions" }, [
      el("button", { type: "button", className: "secondary small", text: "Assets", onclick: () => loadAssets(s.id) }),
      canWrite() ? el("button", { type: "button", className: "small", text: "Run scan", onclick: (e) => runScan(s.id, e.target) }) : null,
    ]),
  ]));
  clear(box).append(table(["Account", "Captured", "Assets", "Uploaded by", "Uploaded at", ""], rows,
    "No snapshots yet." + (canWrite() ? " Import one above." : "")));
}

function describeAttrs(attrs) {
  if (!attrs || typeof attrs !== "object") return "";
  return Object.entries(attrs).map(([k, v]) => {
    let text;
    if (Array.isArray(v)) {
      text = v.map((item) => (item && typeof item === "object"
        ? Object.entries(item).map(([ik, iv]) => ik + "=" + iv).join(" ") : String(item))).join("; ");
      text = text || "none";
    } else if (v && typeof v === "object") {
      text = JSON.stringify(v);
    } else {
      text = String(v);
    }
    return k + ": " + text;
  }).join(" | ");
}

async function loadAssets(snapshotId) {
  const card = $("assets-card");
  const box = clear($("assets-table"));
  const snap = state.snapshots.find((s) => s.id === snapshotId);
  $("assets-title").textContent = "Assets" + (snap ? " - " + snap.account + " (" + snap.captured_at + ")" : "");
  card.hidden = false;
  try {
    const assets = asList(await api("GET", "/api/snapshots/" + encodeURIComponent(snapshotId) + "/assets"), "assets");
    const rows = assets.map((a) => el("tr", null, [
      el("td", null, badge(String(a.type || "").replace(/_/g, " "))),
      el("td", { className: "mono", text: a.asset_id }),
      el("td", { text: a.name ?? "" }),
      el("td", { className: "mono", text: describeAttrs(a.attrs) }),
    ]));
    box.append(table(["Type", "Asset ID", "Name", "Attributes"], rows, "This snapshot has no assets."));
    card.scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    box.append(el("p", { className: "error", text: "Could not load assets: " + err.message }));
  }
}

// ---- history + scans ----
function snapshotLabel(snapshotId) {
  const s = state.snapshots.find((x) => x.id === snapshotId);
  return s ? s.account + " (" + s.captured_at + ")" : String(snapshotId || "").slice(0, 8);
}

function scanLabel(scan) {
  return fmtDate(scan.created_at) + " - " + snapshotLabel(scan.snapshot_id) +
    " - " + (scan.finding_count ?? "?") + " findings";
}

async function runScan(snapshotId, button) {
  if (button) button.disabled = true;
  try {
    const scan = await api("POST", "/api/snapshots/" + encodeURIComponent(snapshotId) + "/scan");
    const count = scan && (scan.finding_count ?? (scan.findings ? scan.findings.length : undefined));
    showMessage("Scan finished" + (count !== undefined ? ": " + count + " findings." : "."), "success");
    await loadScans();
    const scanId = scan && (scan.id || scan.scan_id);
    if (scanId) {
      selectTab("scans-tab");
      loadFindings(scanId);
    }
  } catch (err) {
    reportError(err, "Scan failed");
  } finally {
    if (button) button.disabled = false;
  }
}

async function loadScans() {
  const box = $("scans-table");
  try {
    state.scans = asList(await api("GET", "/api/scans"), "scans");
  } catch (err) {
    clear(box).append(el("p", { className: "error", text: "Could not load scans: " + err.message }));
    return;
  }
  const rows = state.scans.map((s) => el("tr", { className: s.id === state.scanId ? "selected" : null }, [
    el("td", { text: fmtDate(s.created_at) }),
    el("td", { text: snapshotLabel(s.snapshot_id) }),
    el("td", { text: s.finding_count ?? "" }),
    el("td", { text: s.engine_version ?? "" }),
    el("td", { text: s.duration_ms !== undefined && s.duration_ms !== null ? Number(s.duration_ms).toFixed(1) + " ms" : "" }),
    el("td", { text: s.created_by ?? "" }),
    el("td", { className: "actions" },
      el("button", { type: "button", className: "small", text: "Findings", onclick: () => loadFindings(s.id) })),
  ]));
  clear(box).append(table(["When", "Snapshot", "Findings", "Engine", "Duration", "By", ""], rows,
    "No scans yet. Run one from the Snapshots tab."));
  fillCompareSelects();
}

function fillCompareSelects() {
  const a = $("compare-a");
  const b = $("compare-b");
  const keepA = a.value;
  const keepB = b.value;
  for (const sel of [a, b]) {
    clear(sel);
    state.scans.forEach((s) => sel.append(el("option", { value: s.id, text: scanLabel(s) })));
  }
  // Scans come newest first: default to comparing the two latest.
  if (state.scans.length > 1) {
    a.value = state.scans[1].id;
    b.value = state.scans[0].id;
  }
  if (keepA && state.scans.some((s) => s.id === keepA)) a.value = keepA;
  if (keepB && state.scans.some((s) => s.id === keepB)) b.value = keepB;
}

const findingKey = (f) => f.rule_id + " @ " + f.asset_id;

async function compareScans(olderId, newerId) {
  const out = clear($("compare-result"));
  if (!olderId || !newerId || olderId === newerId) {
    out.append(el("p", { className: "error", text: "Pick two different scans." }));
    return;
  }
  try {
    const [older, newer] = await Promise.all([olderId, newerId].map(async (id) =>
      asList(await api("GET", "/api/scans/" + encodeURIComponent(id) + "/findings"), "findings")));
    const oldKeys = new Set(older.map(findingKey));
    const newKeys = new Set(newer.map(findingKey));
    const added = newer.filter((f) => !oldKeys.has(findingKey(f)));
    const gone = older.filter((f) => !newKeys.has(findingKey(f)));
    const same = newer.filter((f) => oldKeys.has(findingKey(f)));

    const column = (title, list, cls) => el("div", null, [
      el("h3", { className: cls, text: title + " (" + list.length + ")" }),
      list.length
        ? el("ul", null, list.map((f) => el("li", null, [badge(f.severity, "sev-" + f.severity), " ", findingKey(f)])))
        : el("p", { className: "empty", text: "None" }),
    ]);
    out.append(el("div", { className: "compare-grid" }, [
      column("New in newer scan", added, "bad-text"),
      column("Gone in newer scan", gone, "ok-text"),
      column("In both", same, null),
    ]));
  } catch (err) {
    out.append(el("p", { className: "error", text: "Could not compare: " + err.message }));
  }
}

// ---- FR-3..6 findings ----
const SEVERITIES = new Set(SEVERITY_ORDER);
const STATUSES = new Set(Object.keys(STATUS_LABELS));
const MIN_NOTE_LENGTH = 10;

function currentFilters() {
  return { severity: $("filter-severity").value, status: $("filter-status").value };
}

function showValue(v) {
  if (v === undefined) return "";
  return typeof v === "object" && v !== null ? JSON.stringify(v) : String(v);
}

function evidenceRow(f, colspan) {
  const ev = f.evidence || {};
  const pairs = [
    ["Field", ev.field],
    ["Actual", showValue(ev.actual)],
    ["Expected", showValue(ev.expected)],
    ["Risk score", f.score_reason ? f.risk_score + " - " + f.score_reason : f.risk_score],
    ["Recommended action", f.recommendation],
    ["Rule", f.rule_id + (f.rule_version ? " v" + f.rule_version : "")],
  ];
  if (f.status_note) pairs.push(["Status note", f.status_note + (f.status_by ? " (" + f.status_by + ")" : "")]);
  const dl = el("dl", null, pairs.flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { text: v ?? "" })]));
  return el("tr", { className: "detail-row", hidden: true },
    el("td", { colspan: String(colspan) }, el("div", { className: "evidence" }, dl)));
}

async function loadFindings(scanId, filters) {
  state.scanId = scanId;
  filters = filters || currentFilters();
  const card = $("findings-card");
  const box = clear($("findings-table"));
  const summary = clear($("findings-summary"));
  card.hidden = false;

  const scan = state.scans.find((s) => s.id === scanId);
  $("findings-title").textContent = "Findings" + (scan ? " - " + scanLabel(scan) : "");
  document.querySelectorAll("#scans-table tbody tr").forEach((tr, i) => {
    tr.classList.toggle("selected", !!state.scans[i] && state.scans[i].id === scanId);
  });

  // Only send filter values we know are valid; the server validates again.
  const params = new URLSearchParams();
  if (SEVERITIES.has(filters.severity)) params.set("severity", filters.severity);
  if (STATUSES.has(filters.status)) params.set("status", filters.status);
  const qs = params.toString() ? "?" + params.toString() : "";

  let findings;
  try {
    findings = asList(await api("GET", "/api/scans/" + encodeURIComponent(scanId) + "/findings" + qs), "findings");
  } catch (err) {
    box.append(el("p", { className: "error", text: "Could not load findings: " + err.message }));
    return;
  }

  // Highest risk first (the server should already do this, but keep the view stable).
  findings.sort((a, b) => (b.risk_score ?? 0) - (a.risk_score ?? 0));

  const counts = {};
  findings.forEach((f) => { counts[f.severity] = (counts[f.severity] || 0) + 1; });
  summary.append(badge(findings.length + " shown"));
  SEVERITY_ORDER.forEach((sev) => { if (counts[sev]) summary.append(badge(counts[sev] + " " + sev, "sev-" + sev)); });

  const headers = ["Risk", "Severity", "Rule", "Asset", "Reason", "Status", ""];
  const rows = [];
  for (const f of findings) {
    const detail = evidenceRow(f, headers.length);
    const toggle = el("button", { type: "button", className: "secondary small", text: "Evidence",
      "aria-expanded": "false",
      onclick: () => {
        detail.hidden = !detail.hidden;
        toggle.setAttribute("aria-expanded", String(!detail.hidden));
      } });
    const actions = [toggle];
    if (canWrite()) {
      if (f.status !== "remediated") {
        actions.push(el("button", { type: "button", className: "small", text: "Mark fixed",
          onclick: () => setFindingStatus(f.id, "remediated") }));
      }
      if (f.status !== "exception") {
        actions.push(el("button", { type: "button", className: "small danger", text: "Accept risk",
          onclick: () => setFindingStatus(f.id, "exception") }));
      }
      if (f.status !== "open") {
        actions.push(el("button", { type: "button", className: "secondary small", text: "Reopen",
          onclick: () => setFindingStatus(f.id, "open") }));
      }
    }
    rows.push(el("tr", null, [
      el("td", { text: f.risk_score ?? "" }),
      el("td", null, badge(f.severity, "sev-" + f.severity)),
      el("td", { text: f.rule_title || f.rule_id }),
      el("td", { className: "mono", text: f.asset_id }),
      el("td", { text: f.reason }),
      el("td", null, badge(STATUS_LABELS[f.status] || f.status, "st-" + f.status)),
      el("td", { className: "actions" }, actions),
    ]));
    rows.push(detail);
  }
  box.append(table(headers, rows, filters.severity || filters.status
    ? "No findings match these filters." : "No findings - this snapshot passed every enabled rule."));
}

async function setFindingStatus(findingId, status) {
  const body = { status };
  if (status === "exception") {
    const note = window.prompt("Why is this risk accepted? (at least " + MIN_NOTE_LENGTH + " characters)");
    if (note === null) return; // cancelled
    if (note.trim().length < MIN_NOTE_LENGTH) {
      showMessage("A note of at least " + MIN_NOTE_LENGTH + " characters is required to accept a risk.", "error");
      return;
    }
    if (!window.confirm("Accept this risk? The finding will be marked as an exception and recorded in the audit log.")) return;
    body.note = note.trim();
    body.confirm = true;
  } else if (status === "remediated") {
    if (!window.confirm("Mark this finding as fixed?")) return;
    body.confirm = true;
  } else {
    body.confirm = true;
  }

  try {
    await api("PATCH", "/api/findings/" + encodeURIComponent(findingId), body);
    showMessage("Finding updated to \"" + (STATUS_LABELS[status] || status) + "\".", "success");
    if (state.scanId) await loadFindings(state.scanId);
  } catch (err) {
    const messages = {
      NOTE_REQUIRED: "A note of at least " + MIN_NOTE_LENGTH + " characters is required.",
      CONFIRMATION_REQUIRED: "The change must be confirmed.",
      FORBIDDEN: "Your role is not allowed to change findings.",
    };
    showMessage((messages[err.code] || err.message) + " (" + err.code + ")", "error");
  }
}

function filenameFrom(disposition, fallback) {
  const m = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(disposition || "");
  // Keep only safe characters so a header value can't produce an odd file name.
  const name = m ? decodeURIComponent(m[1]).replace(/[^A-Za-z0-9._-]/g, "_") : "";
  return name || fallback;
}

async function exportReport(scanId) {
  if (!scanId) return;
  const button = $("export-btn");
  button.disabled = true;
  try {
    // Plain GET, so no CSRF header is needed; the session cookie identifies the user.
    const res = await fetch("/api/scans/" + encodeURIComponent(scanId) + "/export", {
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    });
    if (!res.ok) {
      const data = await res.json().catch(() => null);
      const err = (data && data.error) || {};
      throw new ApiError(res.status, err.code || "HTTP_" + res.status, err.message || res.statusText);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = el("a", { href: url, download: filenameFrom(res.headers.get("Content-Disposition"),
      "cloudposture-report-" + scanId + ".json") });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showMessage("Report downloaded.", "success");
  } catch (err) {
    if (err.code === "AUTH_REQUIRED" || err.code === "SESSION_EXPIRED") handleSessionLost(err);
    else reportError(err, "Export failed");
  } finally {
    button.disabled = false;
  }
}

// ---- admin ----
// GET /api/admin/rules may return a list of rules or a {rule_id: {...}} map.
function normalizeRules(data) {
  if (Array.isArray(data)) return data;
  const src = data && (data.rules || data);
  if (Array.isArray(src)) return src;
  if (src && typeof src === "object") return Object.entries(src).map(([id, r]) => ({ rule_id: id, ...r }));
  return [];
}

async function loadRules() {
  if (!isAdmin()) return;
  const box = $("rules-table");
  let rules;
  try {
    rules = normalizeRules(await api("GET", "/api/admin/rules"));
  } catch (err) {
    clear(box).append(el("p", { className: "error", text: "Could not load rules: " + err.message }));
    return;
  }
  const rows = rules.map((r) => {
    const enabled = el("input", { type: "checkbox", "aria-label": "Enabled " + r.rule_id });
    enabled.checked = !!r.enabled;
    const params = el("textarea", { rows: "2", spellcheck: "false", "aria-label": "Parameters " + r.rule_id });
    params.value = JSON.stringify(r.params || {});
    const save = el("button", { type: "button", className: "small", text: "Save",
      onclick: () => saveRule(r.rule_id, enabled.checked, params.value, save) });
    return el("tr", null, [
      el("td", { className: "mono", text: r.rule_id }),
      el("td", { text: r.title || r.rule_title || "" }),
      el("td", null, r.severity ? badge(r.severity, "sev-" + r.severity) : ""),
      el("td", null, enabled),
      el("td", null, params),
      el("td", { className: "actions" }, save),
    ]);
  });
  clear(box).append(table(["Rule", "Title", "Severity", "Enabled", "Parameters (JSON)", ""], rows, "No rules found."));
}

async function saveRule(ruleId, enabled, paramsText, button) {
  let params;
  try {
    params = JSON.parse(paramsText || "{}");
    if (!params || typeof params !== "object" || Array.isArray(params)) throw new Error("not an object");
  } catch (e) {
    showMessage("Parameters for " + ruleId + " must be a JSON object, e.g. {\"max_age_days\": 90}.", "error");
    return;
  }
  const summary = ruleId + ": " + (enabled ? "enabled" : "DISABLED") + ", params " + JSON.stringify(params);
  if (!window.confirm("Save this rule change?\n\n" + summary + "\n\nIt affects every new scan and is recorded in the audit log.")) return;

  button.disabled = true;
  try {
    await api("PUT", "/api/admin/rules/" + encodeURIComponent(ruleId), { enabled, params, confirm: true });
    showMessage("Rule " + ruleId + " saved.", "success");
    await loadRules();
  } catch (err) {
    reportError(err, "Could not save " + ruleId);
  } finally {
    button.disabled = false;
  }
}

async function loadAudit() {
  if (!isAdmin()) return;
  const box = $("audit-table");
  let events;
  try {
    events = asList(await api("GET", "/api/admin/audit?limit=200"), "events");
  } catch (err) {
    clear(box).append(el("p", { className: "error", text: "Could not load audit log: " + err.message }));
    return;
  }
  const rows = events.map((e) => {
    const outcomeCls = /^(success|ok|allowed)$/i.test(e.outcome || "") ? "st-remediated" : "st-open";
    const details = e.details && typeof e.details === "object" ? JSON.stringify(e.details) : (e.details ?? "");
    return el("tr", null, [
      el("td", { text: e.seq }),
      el("td", { text: fmtDate(e.ts) }),
      el("td", { text: e.actor ?? "" }),
      el("td", { text: e.role ?? "" }),
      el("td", { text: e.action }),
      el("td", { className: "mono", text: e.target ?? "" }),
      el("td", null, badge(e.outcome || "", outcomeCls)),
      el("td", { className: "mono", text: details }),
      el("td", { className: "mono", title: e.hash || "", text: (e.hash || "").slice(0, 12) }),
    ]);
  });
  clear(box).append(table(["#", "Time", "Actor", "Role", "Action", "Target", "Outcome", "Details", "Hash"],
    rows, "The audit log is empty."));
}

async function verifyAudit() {
  const out = clear($("audit-verify"));
  try {
    const res = await api("GET", "/api/admin/audit/verify");
    if (res && res.valid) {
      out.append(el("p", { className: "ok-text", text: "Hash chain is intact." +
        (res.count !== undefined ? " " + res.count + " events checked." : "") }));
    } else {
      out.append(el("p", { className: "bad-text", text: "Hash chain is BROKEN" +
        (res && res.broken_at_seq !== null && res.broken_at_seq !== undefined
          ? " at event #" + res.broken_at_seq : "") + ". The audit log may have been tampered with." }));
    }
  } catch (err) {
    out.append(el("p", { className: "error", text: "Could not verify: " + err.message }));
  }
}

// ---- start up ----
function bindEvents() {
  $("login-form").addEventListener("submit", (e) => {
    e.preventDefault();
    login($("login-username").value.trim(), $("login-password").value);
  });
  $("logout-btn").addEventListener("click", logout);
  document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => selectTab(t.dataset.tab)));

  $("upload-form").addEventListener("submit", (e) => {
    e.preventDefault();
    uploadSnapshot($("upload-file").files[0]);
  });
  $("refresh-snapshots").addEventListener("click", loadSnapshots);
  $("close-assets").addEventListener("click", () => { $("assets-card").hidden = true; });

  $("refresh-scans").addEventListener("click", loadScans);
  $("compare-form").addEventListener("submit", (e) => {
    e.preventDefault();
    compareScans($("compare-a").value, $("compare-b").value);
  });
  $("filter-form").addEventListener("submit", (e) => {
    e.preventDefault();
    if (state.scanId) loadFindings(state.scanId, currentFilters());
  });
  $("export-btn").addEventListener("click", () => exportReport(state.scanId));

  $("refresh-rules").addEventListener("click", loadRules);
  $("refresh-audit").addEventListener("click", loadAudit);
  $("verify-audit").addEventListener("click", verifyAudit);
}

async function init() {
  bindEvents();
  const notice = takeNotice();
  try {
    const me = await api("GET", "/api/auth/me");
    state.user = { username: me.username, role: me.role };
    state.csrf = me.csrf_token;
    showApp();
  } catch (err) {
    showLogin();
    if (notice) showMessage(notice.text, notice.kind);
  }
}

document.addEventListener("DOMContentLoaded", init);
