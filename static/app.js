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
  showLogin();
  showMessage(err.code === "SESSION_EXPIRED" ? "Your session expired. Please sign in again." : "Please sign in.", "error");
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
  showLogin();
  showMessage("You have been signed out.");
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
async function uploadSnapshot(file) {
  // TODO(Dawood): POST /api/snapshots (FormData); show error.details for invalid files
}

async function loadSnapshots() {
  // TODO(Dawood): table with "Assets" and "Run scan" buttons
}

async function loadAssets(snapshotId) {
  // TODO(Dawood)
}

// ---- history + scans ----
async function runScan(snapshotId) {
  // TODO(Dawood)
}

async function loadScans() {
  // TODO(Dawood): scan history so two results can be compared
}

// ---- FR-3..6 findings ----
async function loadFindings(scanId, filters) {
  // TODO(Dawood): severity/status filters; each row: risk, severity, rule, asset, reason,
  // status, and an "Evidence" toggle showing evidence + score_reason + recommendation
}

async function setFindingStatus(findingId, status) {
  // TODO(Dawood): "Accept risk" asks for a note AND a confirm() before sending
}

async function exportReport(scanId) {
  // TODO(Dawood): download the JSON from /api/scans/{id}/export
}

// ---- admin ----
async function loadRules() {
  // TODO(Dawood): edit enabled + params, confirm before saving
}

async function loadAudit() {
  // TODO(Dawood): table + "Verify hash chain" button
}

// ---- start up ----
function bindEvents() {
  $("login-form").addEventListener("submit", (e) => {
    e.preventDefault();
    login($("login-username").value.trim(), $("login-password").value);
  });
  $("logout-btn").addEventListener("click", logout);
  document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => selectTab(t.dataset.tab)));
}

async function init() {
  bindEvents();
  try {
    const me = await api("GET", "/api/auth/me");
    state.user = { username: me.username, role: me.role };
    state.csrf = me.csrf_token;
    showApp();
  } catch (err) {
    showLogin();
  }
}

document.addEventListener("DOMContentLoaded", init);
