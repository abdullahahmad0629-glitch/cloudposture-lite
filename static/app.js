// OWNER: Dawood
// Talk to the API in docs/CONTRACTS.md section 7.
// Security rules for the frontend:
//  - never put server data into innerHTML (XSS); use textContent / createElement
//  - send the X-CSRF-Token header on POST/PUT/PATCH/DELETE
//  - hiding buttons by role is only cosmetic; the server enforces permissions
"use strict";

const state = { user: null, csrf: null, scanId: null };

async function api(method, path, body) {
  // TODO(Dawood): fetch wrapper: add X-CSRF-Token on non-GET, send JSON or FormData,
  // throw an Error with error.code / error.message from {"error": {...}} responses
}

// ---- login ----
async function login(username, password) {
  // TODO(Dawood): POST /api/auth/login, save csrf_token, then showApp()
}

async function logout() {
  // TODO(Dawood)
}

function showApp() {
  // TODO(Dawood): show/hide sections by role, load snapshots + scans (+ admin panels)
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

// TODO(Dawood): on page load call GET /api/auth/me -> showApp() or show the login form
