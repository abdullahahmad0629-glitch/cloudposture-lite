// OWNER: Husnain
// Talk to the API in docs/CONTRACTS.md section 7.
// Security rules for the frontend:
//  - never put server data into innerHTML (XSS); use textContent / createElement
//  - send the X-CSRF-Token header on POST/PUT/PATCH/DELETE
//  - hiding buttons by role is only cosmetic; the server enforces permissions
"use strict";

const state = { user: null, csrf: null, scanId: null };

async function api(method, path, body) {
  // TODO(Husnain): fetch wrapper: add X-CSRF-Token on non-GET, send JSON or FormData,
  // throw an Error with error.code / error.message from {"error": {...}} responses
}

// ---- login ----
async function login(username, password) {
  // TODO(Husnain): POST /api/auth/login, save csrf_token, then showApp()
}

async function logout() {
  // TODO(Husnain)
}

function showApp() {
  // TODO(Husnain): show/hide sections by role, load snapshots + scans (+ admin panels)
}

// ---- FR-1 import / FR-2 inventory ----
async function uploadSnapshot(file) {
  // TODO(Husnain): POST /api/snapshots (FormData); show error.details for invalid files
}

async function loadSnapshots() {
  // TODO(Husnain): table with "Assets" and "Run scan" buttons
}

async function loadAssets(snapshotId) {
  // TODO(Husnain)
}

// ---- history + scans ----
async function runScan(snapshotId) {
  // TODO(Husnain)
}

async function loadScans() {
  // TODO(Husnain): scan history so two results can be compared
}

// ---- FR-3..6 findings ----
async function loadFindings(scanId, filters) {
  // TODO(Husnain): severity/status filters; each row: risk, severity, rule, asset, reason,
  // status, and an "Evidence" toggle showing evidence + score_reason + recommendation
}

async function setFindingStatus(findingId, status) {
  // TODO(Husnain): "Accept risk" asks for a note AND a confirm() before sending
}

async function exportReport(scanId) {
  // TODO(Husnain): download the JSON from /api/scans/{id}/export
}

// ---- admin ----
async function loadRules() {
  // TODO(Husnain): edit enabled + params, confirm before saving
}

async function loadAudit() {
  // TODO(Husnain): table + "Verify hash chain" button
}

// TODO(Husnain): on page load call GET /api/auth/me -> showApp() or show the login form
