"use strict";

const preview = !window.__TAURI__;
const previewTime = Math.floor(Date.now() / 1000);
const previewStatus = {
  initialized: true, unlocked: true, approvers_enrolled: 1, tier: "Pro", expired: false,
  license_expires_at: null, org_id: "example-org", policy_seq: 4,
  policy_expires_at: null, siem_enabled: true, siem_drop_count: 0,
  siem_config_error: null, siem_last_error: null,
  bwrap_version: "0.12.0", bwrap_supported: true
};
const previewProfiles = {
  profiles: [
    { name: "github", methods: ["GET", "POST"], org_blocked_methods: ["DELETE"], restricted_paths: ["/user/keys"], hosts: [{ host: "api.github.com", inject: true, org_blocked: false }] },
    { name: "llm", methods: ["GET", "POST"], org_blocked_methods: [], restricted_paths: [], hosts: [{ host: "api.openai.com", inject: true, org_blocked: false }] },
    { name: "pkg", methods: ["GET", "POST"], org_blocked_methods: [], restricted_paths: [], hosts: [{ host: "registry.npmjs.org", inject: true, org_blocked: false }] },
    { name: "ssh", methods: [], org_blocked_methods: [], restricted_paths: [], hosts: [] }
  ],
  org_constraints: { allowed_hosts: ["api.github.com"], denied_hosts: [], denied_path_prefixes: ["/user/keys"], allowed_ssh_hosts: ["git.example.org"], denied_ssh_hosts: [] }
};
const previewRows = [
  { seq: 127, ts: previewTime - 5500, kind: "session_start", profile: "github,llm", host: null, method: null, path: null, reason: null },
  { seq: 128, ts: previewTime - 5400, kind: "tripwire", profile: "github", host: "[redacted]", method: "POST", path: "[redacted]", reason: "tripwire" },
  { seq: 129, ts: previewTime - 2200, kind: "deny", profile: "llm", host: "api.openai.com", method: "GET", path: "/v1/files", reason: "credential-path" },
  { seq: 130, ts: previewTime - 720, kind: "inject", profile: "github", host: "api.github.com", method: "GET", path: "/repos/*/*/pulls", reason: null },
  { seq: 131, ts: previewTime - 120, kind: "deny", profile: "github", host: "api.github.com", method: "POST", path: "/repos/*/*/issues", reason: "reflected-secret" }
];
const previewMetadata = [
  { name: "github-work", name_redacted: false, kind: "github", scopes: ["api.github.com", "github.com", "uploads.github.com"], fingerprint: null },
  { name: "openai-project", name_redacted: false, kind: "openai", scopes: ["api.openai.com"], fingerprint: null },
  { name: "anthropic-team", name_redacted: false, kind: "anthropic", scopes: ["api.anthropic.com"], fingerprint: null },
  { name: "example-ssh-key", name_redacted: false, kind: "ssh", scopes: ["git.example.org"], fingerprint: "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG" }
];
const previewHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const previewChallenge = {
  challenge_id: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  vault_id: "0123456789abcdef0123456789abcdef",
  action: "run_session",
  host: "api.github.com",
  repo: "my-org/allowed-repo",
  branch: "",
  method: "",
  path_or_ref: 'profile=github cmd=gh github_app=allowed-repo-app permissions=contents=read timeout=600s argv=["gh","pr","list"]',
  payload_sha256: previewHex,
  session_id: null,
  requester_uid: 1000,
  issued_at: previewTime,
  expires_at: previewTime + 45
};
previewChallenge.sign_command = `bsv-approver sign bsvc1.${btoa(JSON.stringify({
  vault_id: previewChallenge.vault_id,
  challenge_nonce: previewChallenge.challenge_id,
  requester_uid: previewChallenge.requester_uid,
  scope: {
    action: previewChallenge.action, host: previewChallenge.host, repo: previewChallenge.repo,
    branch: "", method: "", path_or_ref: previewChallenge.path_or_ref, payload_sha256: previewHex
  },
  issued_at: previewChallenge.issued_at,
  expires_at: previewChallenge.expires_at
}))}`;

async function previewInvoke(command) {
  switch (command) {
    case "status": return previewStatus;
    case "profiles": return previewProfiles;
    case "ledger": return previewRows;
    case "list_metadata": return previewMetadata;
    case "audit_pubkey": return previewHex;
    case "pending_approval": return null;
    case "approvals": return [{
      id: "example",
      profile: "github",
      argv0: "gh",
      github_app: "allowed-repo-app",
      secret: null,
      ssh_key: null,
      requester_pid: 1234,
      remaining_ms: 45000,
      challenge: previewChallenge
    }];
    default: throw new Error("This action is unavailable in Preview Mode.");
  }
}

const invoke = preview ? previewInvoke : (...args) => window.__TAURI__.core.invoke(...args);
const element = (id) => document.getElementById(id);
const error = element("error");
const viewInfo = {
  vault: "Vault",
  profiles: "Profiles",
  ledger: "Live ledger",
  alerts: "Tripwire & approvals"
};
let latestRows = [];
let currentState = null;
let connected = false;
let refreshing = false;
let lastSequence = null;
let alertUntil = 0;
let trayState = null;
let refreshFailed = false;
let secretSignature = null;
let profileSignature = null;
let rowSignature = null;
let drillRunning = false;
let latestMetadata = [];
let selectedSecret = null;
let secretFilter = "all";
let lastDrawerTrigger = null;
let gatedApproval = null;
let gatedBusy = false;
let gatedGeneration = 0;
let auditKey = null;
let auditKeyRetryAt = 0;
let exportingAudit = false;
const approvalElements = new Map();

function node(tag, text, className) {
  const result = document.createElement(tag);
  if (text != null) result.textContent = text;
  if (className) result.className = className;
  return result;
}

function plural(count, singular, pluralWord) {
  return `${count} ${count === 1 ? singular : (pluralWord || `${singular}s`)}`;
}

function date(value) {
  if (value == null) return "Not set";
  const timestamp = new Date(value * 1000);
  return Number.isNaN(timestamp.getTime()) ? "Invalid timestamp" : timestamp.toLocaleString();
}

function formatDestination(row) {
  const host = row.host || "";
  const path = row.path || "";
  const target = host === "[redacted]" && path === "[redacted]"
    ? "[redacted]"
    : [host, path].filter(Boolean).join(" ");
  return [row.method, target].filter(Boolean).join(" · ") || "—";
}

function setError(failure) {
  error.textContent = String(failure);
  error.hidden = false;
}

function clearError() {
  error.textContent = "";
  error.hidden = true;
}

function setTone(target, text, tone) {
  target.textContent = text;
  target.className = `tone-${tone}`;
}

function setStatePill(text, tone) {
  const pill = element("state-pill");
  pill.className = `state-pill ${tone}`;
  pill.replaceChildren(node("span", null, `status-dot ${tone}`), document.createTextNode(` ${text}`));
}

function showView(view) {
  if (!Object.hasOwn(viewInfo, view)) return;
  closeDrawer(false);
  clearBackupForm();
  clearRestoreForm();
  element("gated-result").textContent = "";
  document.querySelectorAll(".view").forEach((section) => { section.hidden = section.id !== view; });
  document.querySelectorAll(".nav-item").forEach((button) => {
    const active = button.dataset.view === view;
    button.classList.toggle("is-active", active);
    if (active) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  });
  element("view-title").textContent = viewInfo[view];
}

function setAvailability() {
  const unavailable = preview || !connected;
  const gateClosed = unavailable || gatedBusy || gatedApproval !== null;
  document.querySelectorAll("#quick-lock, #verify, #show-backup, #show-restore").forEach((control) => {
    control.disabled = unavailable;
  });
  document.querySelectorAll("#export-backup input, #export-backup button, #restore-backup input, #restore-backup button").forEach((control) => {
    if (control.id === "cancel-backup" || control.id === "cancel-restore") return;
    control.disabled = gateClosed;
  });
  element("gated-signature").disabled = unavailable || gatedBusy;
  element("submit-gated-approval").disabled = unavailable || gatedBusy;
  element("cancel-gated-approval").disabled = gatedBusy;
  element("export-audit").disabled = unavailable || exportingAudit;
  element("copy-audit-pubkey").disabled = !auditKey;
  element("drill").disabled = unavailable || drillRunning;
  document.querySelectorAll("#quick-unlock, #unlock input, #unlock button").forEach((control) => {
    control.disabled = unavailable || !currentState?.initialized;
  });
  element("open-import").disabled = unavailable || !currentState?.unlocked;
  document.querySelectorAll("#import input, #import select, #import button").forEach((control) => {
    control.disabled = gateClosed || !currentState?.unlocked;
  });
  element("delete-secret").disabled = unavailable || !selectedSecret || selectedSecret.name_redacted;
  document.querySelectorAll("#delete-secret-form input, #delete-secret-form button").forEach((control) => {
    if (control.id === "cancel-delete") return;
    control.disabled = gateClosed || !selectedSecret || selectedSecret.name_redacted;
  });
  element("copy-command").disabled = !selectedSecret || selectedSecret.name_redacted;
  document.querySelectorAll("[data-daemon-action]").forEach((control) => {
    control.disabled = unavailable || control.dataset.blocked === "true" || control.dataset.busy === "true";
  });
  document.querySelectorAll("[data-approval-input]").forEach((input) => {
    input.disabled = unavailable;
  });
}

function setUnavailable() {
  connected = false;
  auditKey = null;
  auditKeyRetryAt = 0;
  element("audit-pubkey").textContent = "—";
  setStatePill("Unavailable", "critical");
  element("connection-dot").className = "status-dot critical";
  element("connection-label").textContent = "Daemon not connected";
  setAvailability();
}

async function run(action) {
  clearError();
  try {
    await action();
    await refresh();
    return true;
  } catch (failure) {
    setError(failure);
    return false;
  }
}

function renderStatus(state, metadata) {
  connected = true;
  currentState = state;
  if (preview) {
    setStatePill("Preview", "warning");
  } else {
    const stateText = !state.initialized ? "Not initialized" : state.unlocked ? "Unlocked" : "Locked";
    const tone = state.unlocked ? "success" : "warning";
    setStatePill(stateText, tone);
  }
  element("connection-dot").className = `status-dot ${preview ? "warning" : "success"}`;
  element("connection-label").textContent = preview ? "Preview mode · no daemon" : "Connected to local daemon";
  const sshCount = metadata.filter((item) => item.kind === "ssh").length;
  const apiCount = metadata.length - sshCount;
  element("secret-count").textContent = !state.initialized
    ? "Vault not initialized"
    : state.unlocked
      ? `${plural(metadata.length, "secret")} (${apiCount} API, ${sshCount} SSH)`
      : "Vault locked";
  element("quick-lock").hidden = !state.unlocked;
  element("quick-unlock").hidden = state.unlocked || (!element("drawer").hidden && !element("unlock-panel").hidden);
  if (!state.unlocked && !element("inspector-panel").hidden) closeDrawer(false);
  setTone(element("license-tier"), `${state.tier}${state.expired ? " · expired" : ""}`, state.expired ? "warning" : "neutral");
  element("license-detail").textContent = state.expired
    ? `Expired ${date(state.license_expires_at)} · backup still free`
    : state.license_expires_at == null ? "No expiry" : `Expires ${date(state.license_expires_at)}`;
  element("org-status").textContent = state.org_id
    ? `${state.org_id}${state.policy_seq == null ? "" : ` · seq ${state.policy_seq}`}` : "None";
  element("org-status").title = element("org-status").textContent;
  element("org-detail").hidden = !state.org_id;
  element("org-detail").textContent = state.policy_expires_at == null ? "No expiry" : `Expires ${date(state.policy_expires_at)}`;
  const bwrapText = state.bwrap_version ? `v${state.bwrap_version}` : "Unavailable";
  setTone(element("bwrap-status"), bwrapText, state.bwrap_supported ? "success" : "critical");
  element("bwrap-status").title = state.bwrap_supported ? "Meets required 0.12.0 floor" : "Bubblewrap 0.12.0 or newer required";
  const siemDetail = element("siem-detail");
  if (state.siem_config_error) {
    element("siem-status").textContent = "Config error";
    element("siem-dot").className = "status-dot critical";
    siemDetail.textContent = state.siem_config_error;
    siemDetail.className = "health-detail is-error";
    siemDetail.hidden = false;
  } else if (state.siem_drop_count > 0 || state.siem_last_error) {
    element("siem-status").textContent = `Degraded · ${plural(state.siem_drop_count, "drop")}`;
    element("siem-dot").className = "status-dot warning";
    siemDetail.textContent = state.siem_last_error || `${plural(state.siem_drop_count, "event")} dropped`;
    siemDetail.className = "health-detail is-warning";
    siemDetail.hidden = false;
  } else {
    element("siem-status").textContent = `${state.siem_enabled ? "Enabled" : "Disabled"} · 0 drops`;
    element("siem-dot").className = `status-dot ${state.siem_enabled ? "success" : "neutral"}`;
    siemDetail.textContent = "";
    siemDetail.className = "health-detail";
    siemDetail.hidden = true;
  }
  setAvailability();
}

function clearDeleteForm() {
  const form = element("delete-secret-form");
  if (!form) return;
  form.hidden = true;
  element("delete-vault-passphrase").value = "";
}

function closeDrawer(restoreFocus = true) {
  const wasOpen = !element("drawer").hidden;
  element("drawer").hidden = true;
  element("passphrase").value = "";
  element("import-value").value = "";
  element("import-vault-passphrase").value = "";
  clearDeleteForm();
  selectedSecret = null;
  element("quick-unlock").hidden = !currentState || currentState.unlocked;
  document.querySelectorAll(".secret-row").forEach((row) => {
    row.classList.remove("is-selected");
    row.querySelector("button").setAttribute("aria-pressed", "false");
  });
  if (wasOpen && restoreFocus && lastDrawerTrigger && typeof lastDrawerTrigger.focus === "function") {
    lastDrawerTrigger.focus();
  }
  lastDrawerTrigger = null;
}

function openDrawer(panel, title, trigger, focusTarget) {
  if (trigger) lastDrawerTrigger = trigger;
  if (panel !== "unlock") element("passphrase").value = "";
  if (panel !== "import") {
    element("import-value").value = "";
    element("import-vault-passphrase").value = "";
  }
  if (panel !== "inspector") {
    clearDeleteForm();
    document.querySelectorAll(".secret-row").forEach((row) => {
      row.classList.remove("is-selected");
      row.querySelector("button").setAttribute("aria-pressed", "false");
    });
  }
  for (const name of ["inspector", "import", "unlock"]) element(`${name}-panel`).hidden = name !== panel;
  element("drawer").setAttribute("aria-label", title);
  element("drawer-title").textContent = title;
  element("drawer").hidden = false;
  if (panel === "unlock") element("quick-unlock").hidden = true;
  element("inspector-result").textContent = "";
  setAvailability();
  const target = focusTarget || element("drawer-title");
  if (target && !target.disabled && typeof target.focus === "function") {
    target.focus();
  } else if (typeof element("drawer-title").focus === "function") {
    element("drawer-title").focus();
  }
}

function scopeText(item) {
  if (item.scopes.length) return item.scopes.join(", ");
  return item.kind === "ssh" ? "Profile defaults" : "No bound hosts";
}

function inspectSecret(item, row, trigger) {
  selectedSecret = item;
  clearDeleteForm();
  document.querySelectorAll(".secret-row").forEach((entry) => {
    entry.classList.toggle("is-selected", entry === row);
    entry.querySelector("button").setAttribute("aria-pressed", String(entry === row));
  });
  element("inspector-name").textContent = item.name;
  element("inspector-kind").textContent = item.kind;
  element("inspector-scope").textContent = scopeText(item);
  const hasFp = Boolean(item.fingerprint);
  element("inspector-fp-label").hidden = !hasFp;
  element("inspector-fp").hidden = !hasFp;
  element("inspector-fp").textContent = item.fingerprint || "";
  element("inspector-hint").textContent = preview
    ? "Preview mode — secret deletion is disabled until connected to a local daemon."
    : item.name_redacted
      ? "Metadata contains a known secret and was redacted. Manage this entry via the CLI."
      : "Secret values stay inside buttersauce-vaultd and are never sent to this window.";
  openDrawer("inspector", "Secret details", trigger || row?.querySelector("button"));
}

function renderSecrets(state, metadata) {
  latestMetadata = metadata;
  const search = element("secret-search").value.trim().toLocaleLowerCase();
  const signature = JSON.stringify([state.initialized, state.unlocked, metadata, search, secretFilter]);
  if (signature === secretSignature) return;
  secretSignature = signature;
  const list = element("secrets");
  list.replaceChildren();
  const matches = metadata.filter((item) => {
    const typeMatches = secretFilter === "all" || (secretFilter === "ssh" ? item.kind === "ssh" : item.kind !== "ssh");
    const text = [item.name, item.kind, ...item.scopes, item.fingerprint || ""].join(" ").toLocaleLowerCase();
    return typeMatches && text.includes(search);
  });
  element("secrets-empty").hidden = state.unlocked && matches.length > 0;
  element("secrets-empty").textContent = !state.initialized
    ? "Vault is not initialized yet. Run `bsv init` in a terminal to create your encrypted vault with a passphrase of at least 12 characters, then unlock here."
    : !state.unlocked
      ? "Vault is locked. Click Unlock vault above to inspect secret metadata, run a drill, or export a backup."
      : metadata.length
        ? "No secrets match the current search or filter."
        : "No secrets stored yet. Click + Import for API tokens, or run `bsv import-github-app` / `bsv import ssh` in a terminal.";
  if (!state.unlocked) return;
  if (selectedSecret && !metadata.some((item) => item.name === selectedSecret.name)) closeDrawer(false);
  for (const item of matches) {
    const row = node("tr", null, "secret-row");
    row.classList.toggle("is-selected", selectedSecret?.name === item.name);
    const nameCell = node("td");
    const name = node("button", item.name, "secret-select");
    name.type = "button";
    name.setAttribute("aria-pressed", String(selectedSecret?.name === item.name));
    nameCell.append(name);
    const kind = node("td", item.kind);
    const scopeTd = node("td");
    const scopeWrap = node("div", null, "secret-scope-cell");
    const summary = [scopeText(item), item.fingerprint].filter(Boolean).join(" · ");
    const chevron = node("span", "›", "row-chevron");
    chevron.setAttribute("aria-hidden", "true");
    scopeWrap.append(node("span", summary, "secret-scope mono"), chevron);
    scopeTd.append(scopeWrap);
    row.addEventListener("click", () => inspectSecret(item, row, name));
    row.append(nameCell, kind, scopeTd);
    list.append(row);
  }
}

function appendRuleRow(container, label, value, extraClass) {
  const row = node("div", null, "profile-rule-row");
  row.append(
    node("span", label, "profile-rule-label"),
    node("span", value, `profile-rule-value ${extraClass || ""}`.trim())
  );
  container.append(row);
}

function renderProfiles(profiles) {
  const signature = JSON.stringify([profiles, currentState?.org_id, currentState?.policy_seq]);
  if (signature === profileSignature) return;
  profileSignature = signature;
  const list = element("profile-list");
  list.replaceChildren();
  for (const profile of profiles.profiles) {
    const section = node("details", null, "profile-row");
    const summary = node("summary");
    const left = node("span", null, "profile-summary-left");
    const caret = node("span", "▸", "profile-caret");
    caret.setAttribute("aria-hidden", "true");
    left.append(caret, node("span", profile.name));
    const toggleLabel = node("span", "Show rules", "muted");
    summary.append(left, toggleLabel);
    section.addEventListener("toggle", () => {
      caret.textContent = section.open ? "▾" : "▸";
      toggleLabel.textContent = section.open ? "Hide rules" : "Show rules";
    });
    section.append(summary);
    const detail = node("div", null, "profile-detail");
    appendRuleRow(detail, "Allowed methods", profile.methods.length ? profile.methods.join(", ") : "None (non-HTTP profile)", profile.methods.length ? "mono" : "is-empty");
    if (profile.org_blocked_methods.length) {
      appendRuleRow(detail, "Blocked by org", profile.org_blocked_methods.join(", "), "mono blocked");
    }
    const hostList = profile.hosts.length
      ? profile.hosts.map((h) => `${h.host}${h.inject ? " (inject)" : ""}${h.org_blocked ? " [blocked]" : ""}`).join(", ")
      : "No HTTP hosts";
    appendRuleRow(detail, "Destinations", hostList, profile.hosts.length ? "mono" : "is-empty");
    if (profile.restricted_paths.length) {
      appendRuleRow(detail, "Restricted paths", `${profile.restricted_paths.join(", ")} (method-specific guards apply)`, "mono blocked");
    }
    section.append(detail);
    list.append(section);
  }
  const constraints = element("org-constraints");
  constraints.replaceChildren();
  const orgBadge = profiles.org_constraints
    ? currentState?.org_id
      ? `Active · ${currentState.org_id}${currentState.policy_seq == null ? "" : ` (seq ${currentState.policy_seq})`}`
      : "Active"
    : "None";
  setTone(element("org-policy-badge"), orgBadge, profiles.org_constraints ? "success" : "neutral");
  if (!profiles.org_constraints) {
    constraints.append(node("div", "No active organization policy.", "muted"));
    return;
  }
  const labels = [
    ["allowed_hosts", "Allowed hosts"],
    ["denied_hosts", "Denied hosts"],
    ["denied_path_prefixes", "Denied path prefixes"],
    ["allowed_ssh_hosts", "Allowed SSH hosts"],
    ["denied_ssh_hosts", "Denied SSH hosts"]
  ];
  for (const [key, label] of labels) {
    const vals = profiles.org_constraints[key] || [];
    const line = node("div", null, "policy-detail-row");
    line.append(
      node("span", label, "profile-rule-label"),
      node("span", vals.length ? vals.join(", ") : "None specified", vals.length ? "profile-rule-value mono" : "profile-rule-value is-empty")
    );
    constraints.append(line);
  }
}

const warningKinds = new Set(["deny", "peer_denied", "policy_violation", "org_policy_rejected", "approval_deny"]);
const eventLabels = {
  tripwire: "Tripwire", deny: "Denied", inject: "Injected", init: "Vault created",
  import: "Imported", remove: "Deleted", unlock: "Unlocked", lock: "Locked",
  backup: "Backup exported", restore: "Backup restored", license: "License installed",
  peer_denied: "Peer denied", policy_violation: "Policy violation",
  org_policy_applied: "Org policy applied", org_policy_rejected: "Org policy rejected",
  ssh_connect: "SSH connect", ssh_identities: "SSH identities", ssh_sign: "SSH sign", ssh_bind: "SSH bind",
  approver_pair: "Approver paired", approver_remove: "Approver removed",
  approval_allow: "Approval allowed", approval_deny: "Approval denied",
  session_start: "Session started", session_end: "Session ended", legacy: "Legacy event"
};

function eventTone(kind) {
  return kind === "tripwire" ? "critical" : warningKinds.has(kind) ? "warning" : "main";
}

function eventLabel(kind) {
  return Object.hasOwn(eventLabels, kind) ? eventLabels[kind] : kind;
}

function eventDetail(row) {
  if (row.reason) return row.reason;
  return row.kind === "legacy" ? "Details withheld" : `Event #${row.seq}`;
}

function addFilterOptions(rows) {
  const filter = element("filter");
  const known = new Set(Array.from(filter.options || [], (option) => option.value));
  for (const row of rows) {
    if (known.has(row.kind)) continue;
    known.add(row.kind);
    const option = node("option", eventLabel(row.kind));
    option.value = row.kind;
    filter.append(option);
  }
}

function activityItem(row) {
  const item = node("li", null, "activity-item");
  const tone = eventTone(row.kind);
  const marker = node("span", null, `activity-marker ${tone}`);
  marker.append(element(row.kind === "tripwire" ? "tripwire-icon" : "deny-icon").content.firstElementChild.cloneNode(true));
  const copy = node("div", null, "activity-copy");
  copy.append(node("div", `${eventLabel(row.kind)}${row.profile ? ` · ${row.profile}` : ""}`, "activity-title"));
  copy.append(node("div", [formatDestination(row), eventDetail(row)].filter((v) => v && v !== "—").join(" · "), "activity-detail"));
  item.append(marker, copy, node("time", date(row.ts), "activity-time"));
  return item;
}

function showRows() {
  addFilterOptions(latestRows);
  const filter = element("filter").value;
  const rows = element("rows");
  const alerts = element("alert-rows");
  rows.replaceChildren();
  alerts.replaceChildren();
  const descending = latestRows.slice().reverse();
  const matching = descending.filter((row) => !filter || row.kind === filter);
  const securityEvents = descending.filter((row) => row.kind === "tripwire" || warningKinds.has(row.kind));
  element("ledger-summary").textContent = `${plural(matching.length, "event")} · Unknown hosts and paths redacted`;
  for (const row of matching) {
    const tr = node("tr");
    const event = node("td", null, "ledger-event");
    event.append(node("span", eventLabel(row.kind), `tone-${eventTone(row.kind)}`));
    tr.append(
      node("td", date(row.ts), "ledger-time"),
      event,
      node("td", row.profile || "—", "ledger-profile"),
      node("td", formatDestination(row), "ledger-destination mono"),
      node("td", eventDetail(row), "ledger-detail")
    );
    rows.append(tr);
  }
  for (const row of securityEvents) alerts.append(activityItem(row));
  element("ledger-empty").hidden = matching.length > 0;
  element("alerts-empty").hidden = securityEvents.length > 0;
}

const actionMeanings = {
  run_session: "Starts a session that can use the listed credentials.",
  import: "Adds or replaces the listed credentials.",
  import_ssh: "Adds or replaces an SSH key.",
  import_github_app: "Adds or replaces a GitHub App.",
  rm: "Permanently deletes a credential.",
  vault_export: "Exports an encrypted backup of every credential.",
  vault_restore: "Restores credentials from a backup.",
  approver_pair: "Trusts another approver key.",
  approver_remove: "Removes an approver key."
};
const actionTitles = {
  import: "Import secret", rm: "Delete secret", vault_export: "Export backup", vault_restore: "Restore backup"
};
const signaturePattern = /^bsvs1\.([0-9a-fA-F]{1,128})\.[0-9a-fA-F]{1,128}\.[0-9a-fA-F]{128}$/;

// Same escaping as bsv-approver, so control and bidi characters cannot disguise a field.
function printable(value) {
  return String(value ?? "").replace(
    /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g,
    (c) => `\\u{${c.codePointAt(0).toString(16)}}`
  );
}

function actionMeaning(action) {
  return Object.hasOwn(actionMeanings, action) ? actionMeanings[action] : "Unrecognized action. Do not approve it.";
}

function signedApprovalFields(challenge) {
  const fields = [
    ["Action", challenge.action],
    ["Host", challenge.host],
    ["Repository", challenge.repo],
    ["Branch", challenge.branch],
    ["Method", challenge.method],
    ["Path or ref", challenge.path_or_ref],
    ["Payload SHA-256", challenge.payload_sha256],
    ["Requester UID", challenge.requester_uid],
    ["Expires", `${date(challenge.expires_at)} (${challenge.expires_at})`],
    ["Issued", `${date(challenge.issued_at)} (${challenge.issued_at})`],
    ["Vault ID", challenge.vault_id],
    ["Challenge nonce", challenge.challenge_id]
  ];
  if (challenge.session_id != null) fields.splice(7, 0, ["Session ID", challenge.session_id]);
  return fields.map(([label, value]) => [label, printable(value)]);
}

function fillApprovalFields(container, challenge) {
  container.replaceChildren();
  for (const [label, value] of signedApprovalFields(challenge)) {
    container.append(node("dt", label), value ? node("dd", value) : node("dd", "Not set", "is-empty"));
  }
}

function signatureProblem(signed, challengeId) {
  const match = signaturePattern.exec(signed);
  if (!match) return "Paste the full bsvs1.<challenge_id>.<key_id>.<signature> line printed by bsv-approver.";
  if (challengeId && match[1] !== challengeId) return "That signature is for a different approval request.";
  return null;
}

function copyText(text, onCopied) {
  return Promise.resolve().then(() => navigator.clipboard.writeText(text)).then(onCopied, setError);
}

function countdown(remainingMs) {
  const seconds = Math.ceil(remainingMs / 1000);
  if (preview) return `${seconds}s remaining (preview)`;
  return seconds > 0 ? `${seconds}s remaining` : "Expired";
}

// Accepts a bsvs1 string in `sigField`, or a raw hex signature there with `keyField` filled in.
function sendSignedApproval(approvalId, approved, keyField, sigField, onStatus, challengeId) {
  const report = (text, tone) => { if (onStatus) onStatus(text, tone); };
  if (!approved) {
    return run(() => invoke("decide_approval", { id: approvalId, approved: false, signed: null, keyId: null, signature: null }))
      .then((ok) => { report(ok ? "Denied" : "Failed", "rejected"); return ok; });
  }
  let signature = sigField.value.trim();
  const keyId = keyField ? keyField.value.trim() : "";
  sigField.value = "";
  const encoded = signature.startsWith("bsvs1.") || !keyId;
  let problem = null;
  if (!signature) {
    problem = "An Ed25519 signature from bsv-approver is required (same-user approval is disabled).";
  } else if (encoded) {
    problem = signatureProblem(signature, challengeId);
  } else if (!/^[0-9a-fA-F]{128}$/.test(signature)) {
    problem = "A raw Ed25519 signature is 128 hex characters.";
  }
  if (problem) {
    setError(problem);
    report(problem, "rejected");
    return Promise.resolve(false);
  }
  let request;
  try {
    request = invoke("decide_approval", encoded
      ? { id: approvalId, approved: true, signed: signature, keyId: null, signature: null }
      : { id: approvalId, approved: true, signed: null, keyId, signature });
  } catch (failure) {
    setError(failure);
    report("Rejected", "rejected");
    return Promise.resolve(false);
  } finally {
    signature = "";
  }
  report("Verifying…", "");
  return run(async () => {
    await request;
    report("Verified", "verified");
  }).then((ok) => {
    if (!ok) report("Rejected", "rejected");
    return ok;
  });
}

function setGatedStatus(text, tone) {
  const status = element("gated-approval-status");
  status.textContent = text;
  status.className = `approval-status ${tone || ""}`.trim();
}

function hideGatedApproval() {
  gatedApproval = null;
  gatedGeneration += 1;
  element("gated-approval").hidden = true;
  element("gated-signature").value = "";
  element("gated-sign-command").textContent = "";
  element("gated-approval-fields").replaceChildren();
  setGatedStatus("");
  setAvailability();
}

function showGatedApproval(outcome) {
  const challenge = outcome.challenge;
  gatedApproval = { challenge, deadline: Date.now() + outcome.remaining_ms };
  gatedGeneration += 1;
  const title = element("gated-approval-title");
  title.textContent = `Approval required: ${actionTitles[challenge.action] || printable(challenge.action)}`;
  element("gated-approval-meaning").textContent = actionMeaning(challenge.action);
  fillApprovalFields(element("gated-approval-fields"), challenge);
  element("gated-sign-command").textContent = challenge.sign_command;
  element("gated-approval-timer").textContent = countdown(outcome.remaining_ms);
  element("gated-signature").value = "";
  setGatedStatus("");
  element("gated-approval").hidden = false;
  setAvailability();
  title.focus();
}

function finishGated(outcome) {
  if (outcome.action === "import") {
    element("import-name").value = "";
    if (!element("import-panel").hidden) closeDrawer(true);
    element("gated-result").textContent = "Secret imported.";
  } else if (outcome.action === "rm") {
    if (!element("inspector-panel").hidden) closeDrawer(true);
    element("gated-result").textContent = "Secret deleted.";
  } else if (outcome.action === "vault_export") {
    clearBackupForm();
    element("gated-result").textContent = `Backup saved: ${outcome.path}`;
  } else if (outcome.action === "vault_restore") {
    clearRestoreForm();
    element("gated-result").textContent = "Backup restored.";
  }
}

function explainGatedError(command, failure) {
  const message = String(failure);
  if (command === "restore_backup" && message.startsWith("EXISTS:")) {
    return `${message} (tick "Overwrite existing secrets" in the restore form)`;
  }
  if (command === "import_secret" && message.includes("A passphrase is required")) {
    showImportOverwrite(true);
    return `${message} (enter your vault passphrase to replace an existing secret)`;
  }
  return message;
}

function settleGated(request, command) {
  gatedBusy = true;
  gatedGeneration += 1;
  setAvailability();
  return run(async () => {
    let outcome;
    try {
      outcome = await request;
    } catch (failure) {
      if (command === "complete_pending_approval") setGatedStatus(String(failure), "rejected");
      throw explainGatedError(command, failure);
    } finally {
      gatedBusy = false;
      gatedGeneration += 1;
      setAvailability();
    }
    if (outcome?.status === "approval_required") {
      if (!element("drawer").hidden) closeDrawer(false);
      showGatedApproval(outcome);
    } else if (outcome?.status === "done") {
      hideGatedApproval();
      finishGated(outcome);
    } else {
      hideGatedApproval();
      throw outcome?.status === "failed" ? outcome.message : "Unexpected response from the desktop process";
    }
  });
}

// Hands secrets to Rust synchronously. `secrets` maps argument names to inputs.
function sendGated(command, args, secrets) {
  const payload = { ...args };
  for (const [key, field] of Object.entries(secrets)) {
    payload[key] = field.value;
    field.value = "";
  }
  element("gated-result").textContent = "";
  let request;
  try {
    request = invoke(command, payload);
  } catch (failure) {
    request = Promise.reject(failure);
  }
  return settleGated(request, command);
}

function submitGatedApproval() {
  if (!gatedApproval || gatedBusy) return Promise.resolve(false);
  const field = element("gated-signature");
  const signed = field.value.trim();
  field.value = "";
  const challengeId = gatedApproval.challenge.challenge_id;
  const problem = signatureProblem(signed, challengeId);
  if (problem) {
    setGatedStatus(problem, "rejected");
    return Promise.resolve(false);
  }
  setGatedStatus("Verifying…");
  return settleGated(invoke("complete_pending_approval", { challengeId, signed }), "complete_pending_approval");
}

async function cancelGatedApproval(message) {
  if (!gatedApproval) return;
  hideGatedApproval();
  if (message) setError(message);
  await Promise.resolve().then(() => invoke("cancel_pending_approval")).catch(setError);
}

function copyGatedCommand() {
  if (!gatedApproval) return Promise.resolve();
  return copyText(gatedApproval.challenge.sign_command, () => setGatedStatus("Command copied.", "verified"));
}

// Keeps the panel in step with Rust, which owns the held request.
async function syncGatedApproval(state) {
  if (gatedBusy) return;
  if (gatedApproval) {
    const remaining = gatedApproval.deadline - Date.now();
    element("gated-approval-timer").textContent = countdown(remaining);
    if (!state.unlocked) return cancelGatedApproval("The vault was locked, so the pending approval was cancelled.");
    if (remaining <= 0) return cancelGatedApproval("This approval request expired. Start the action again.");
  }
  const generation = gatedGeneration;
  const held = await invoke("pending_approval");
  if (generation !== gatedGeneration || gatedBusy) return;
  if (held?.status === "approval_required") {
    if (gatedApproval?.challenge.challenge_id !== held.challenge.challenge_id) showGatedApproval(held);
  } else if (gatedApproval) {
    hideGatedApproval();
    setError("This approval request expired or was cancelled. Start the action again.");
  }
}

function approvalInput(id, label, placeholder) {
  const wrap = node("div", null, "approval-sign-field");
  const caption = node("label", label);
  caption.htmlFor = id;
  const input = node("input", null, "mono");
  input.id = id;
  input.type = "text";
  input.autocomplete = "off";
  input.spellcheck = false;
  input.autocapitalize = "off";
  input.placeholder = placeholder;
  input.dataset.approvalInput = "true";
  wrap.append(caption, input);
  return { wrap, input };
}

function buildApproval(approval) {
  const challenge = approval.challenge;
  const safeId = String(approval.id).replace(/[^a-zA-Z0-9_-]/g, "_");
  const row = node("li", null, "approval-item");
  const head = node("div", null, "approval-head");
  const timer = node("span", null, "approval-timer");
  const heading = [challenge ? challenge.action : "Approval request", approval.profile, approval.argv0];
  head.append(node("span", heading.filter(Boolean).map(printable).join(" · "), "approval-title"), timer);
  const context = [
    challenge ? actionMeaning(challenge.action) : "The daemon sent no readable challenge, so this request can only be denied.",
    `Process ${approval.requester_pid}.`,
    approval.github_app && `GitHub App: ${printable(approval.github_app)}.`,
    approval.secret && `Secret: ${printable(approval.secret)}.`,
    approval.ssh_key && `SSH key: ${printable(approval.ssh_key)}.`,
    "Denied automatically on expiry."
  ];
  row.append(head, node("div", context.filter(Boolean).join(" "), "approval-detail"));

  const statusLabel = node("div", preview ? "Preview mode — daemon approvals are disabled" : "Awaiting paired Ed25519 signature", "approval-status");
  statusLabel.setAttribute("role", "status");
  statusLabel.setAttribute("aria-live", "polite");
  const report = (text, tone) => {
    statusLabel.textContent = text;
    statusLabel.className = `approval-status ${tone || ""}`.trim();
  };
  const signForm = node("form", null, "approval-sign-form");
  const actions = node("div", null, "approval-actions");
  const buttons = [];
  let updateSubmitState = setAvailability;
  const decide = async (approved, keyInput, sigInput) => {
    buttons.forEach((control) => { control.dataset.busy = "true"; });
    setAvailability();
    await sendSignedApproval(approval.id, approved, keyInput, sigInput, report, challenge?.challenge_id);
    buttons.forEach((control) => { delete control.dataset.busy; });
    updateSubmitState();
  };

  if (challenge) {
    const fields = node("dl", null, "approval-fields");
    fillApprovalFields(fields, challenge);
    const copyRow = node("div", null, "copy-row");
    const copyBtn = node("button", "Copy command", "button");
    copyBtn.type = "button";
    copyBtn.addEventListener("click", () => {
      void copyText(challenge.sign_command, () => report("Command copied. Run it on the device that holds your approver key.", "verified"));
    });
    copyRow.append(node("code", challenge.sign_command, "copy-text"), copyBtn);
    row.append(fields, copyRow);

    const signed = approvalInput(`approval-sig-${safeId}`, "Signature from bsv-approver", "bsvs1.<challenge_id>.<key_id>.<signature>");
    const key = approvalInput(`approval-key-${safeId}`, "Approver key ID", "Key ID");
    const raw = approvalInput(`approval-raw-${safeId}`, "Raw hex signature", "128 hex characters");
    const rawRow = node("div", null, "approval-sign-row");
    rawRow.append(key.wrap, raw.wrap);
    const rawDetails = node("details", null, "approval-raw");
    rawDetails.append(node("summary", "Enter a raw key ID and signature instead"), rawRow);
    signForm.append(signed.wrap, rawDetails);

    const submitBtn = node("button", "Submit signed approval", "button button-primary");
    submitBtn.type = "submit";
    submitBtn.dataset.daemonAction = "true";
    updateSubmitState = () => {
      const ready = signed.input.value.trim() || (key.input.value.trim() && raw.input.value.trim());
      submitBtn.dataset.blocked = String(!ready);
      setAvailability();
    };
    for (const { input } of [signed, key, raw]) input.addEventListener("input", updateSubmitState);
    signForm.addEventListener("submit", (event) => {
      event.preventDefault();
      if (signed.input.value.trim()) void decide(true, null, signed.input);
      else void decide(true, key.input, raw.input);
    });
    buttons.push(submitBtn);
  }

  const denyBtn = node("button", "Deny", "button button-danger");
  denyBtn.type = "button";
  denyBtn.dataset.daemonAction = "true";
  denyBtn.addEventListener("click", () => { void decide(false, null, null); });
  buttons.push(denyBtn);
  actions.append(...buttons);
  signForm.append(statusLabel, actions);
  row.append(signForm);
  updateSubmitState();
  return { row, timer, statusLabel };
}

function renderApprovals(pending) {
  const ids = new Set(pending.map((item) => item.id));
  for (const [id, entry] of approvalElements) {
    if (!ids.has(id)) {
      entry.row.remove();
      approvalElements.delete(id);
    }
  }
  const list = element("pending");
  for (const approval of pending) {
    let entry = approvalElements.get(approval.id);
    if (!entry) {
      entry = buildApproval(approval);
      approvalElements.set(approval.id, entry);
      list.append(entry.row);
    }
    entry.timer.textContent = countdown(approval.remaining_ms);
    if (!preview && approval.remaining_ms <= 0) {
      entry.statusLabel.textContent = "Expired";
      entry.statusLabel.className = "approval-status rejected";
    }
  }
  element("pending-empty").hidden = pending.length > 0;
  element("pending-count").textContent = `${pending.length} pending`;
  const recentTripwires = latestRows.filter((row) => row.kind === "tripwire" && row.ts >= Math.floor(Date.now() / 1000) - 86400).length;
  const count = pending.length + recentTripwires;
  const pill = element("alert-count");
  pill.hidden = count === 0;
  pill.textContent = String(count);
  pill.setAttribute("aria-label", `${plural(pending.length, "pending approval")} and ${plural(recentTripwires, "tripwire")} in the last 24 hours`);
}

async function refresh() {
  if (refreshing) return;
  refreshing = true;
  try {
    const [state, profiles, rows, pending] = await Promise.all([
      invoke("status"), invoke("profiles"), invoke("ledger"), invoke("approvals")
    ]);
    const metadata = state.unlocked ? await invoke("list_metadata") : [];
    if (refreshFailed) {
      clearError();
      refreshFailed = false;
    }
    renderStatus(state, metadata);
    renderSecrets(state, metadata);
    renderProfiles(profiles);
    latestRows = rows;
    const newTripwire = lastSequence !== null && rows.some((row) => row.seq > lastSequence && row.kind === "tripwire");
    lastSequence = rows.reduce((max, row) => Math.max(max, row.seq), lastSequence ?? 0);
    if (newTripwire && !preview) {
      alertUntil = Date.now() + 30000;
      await invoke("notify_tripwire").catch(setError);
    }
    const nextTrayState = Date.now() < alertUntil ? "alert" : state.unlocked ? "unlocked" : "locked";
    if (!preview && nextTrayState !== trayState) {
      try {
        await invoke("tray_state", { state: nextTrayState });
        trayState = nextTrayState;
      } catch (failure) {
        setError(failure);
      }
    }
    const nextRows = JSON.stringify([rows, element("filter").value]);
    if (nextRows !== rowSignature) {
      rowSignature = nextRows;
      showRows();
    }
    renderApprovals(pending);
    await syncGatedApproval(state);
    void loadAuditKey();
    setAvailability();
  } catch (failure) {
    refreshFailed = true;
    setUnavailable();
    throw failure;
  } finally {
    refreshing = false;
  }
}

async function loadAuditKey() {
  if (auditKey || Date.now() < auditKeyRetryAt) return;
  auditKeyRetryAt = Date.now() + 10000;
  const target = element("audit-pubkey");
  try {
    auditKey = await invoke("audit_pubkey");
    target.textContent = auditKey;
    target.className = "copy-text";
    target.title = "Verify an export with: bsv audit --verify DIR --pubkey KEY";
  } catch (failure) {
    target.textContent = `Unavailable: ${failure}`;
    target.className = "copy-text is-error";
  }
  element("copy-audit-pubkey").disabled = !auditKey;
}

async function exportAudit() {
  if (exportingAudit) return;
  exportingAudit = true;
  setAvailability();
  const result = element("export-result");
  result.textContent = "Exporting signed audit…";
  try {
    await run(async () => {
      try {
        const done = await invoke("export_audit");
        result.textContent = `Saved ${plural(done.rows, "row")} in ${plural(done.segments, "segment")} to ${done.path}. Verify with: bsv audit --verify '${done.path.replace(/'/g, "'\\''")}' --pubkey ${done.pubkey}`;
      } catch (failure) {
        result.textContent = "";
        throw failure;
      }
    });
  } finally {
    exportingAudit = false;
    setAvailability();
  }
}

function clearBackupForm() {
  element("export-backup").hidden = true;
  element("backup-vault-passphrase").value = "";
  element("backup-passphrase").value = "";
}

function clearRestoreForm() {
  element("restore-backup").hidden = true;
  element("restore-vault-passphrase").value = "";
  element("restore-passphrase").value = "";
  element("restore-overwrite").checked = false;
}

function showImportOverwrite(visible) {
  element("import-overwrite").hidden = !visible;
  const field = element("import-vault-passphrase");
  field.required = visible;
  if (!visible) field.value = "";
}

function updateImportOverwrite() {
  const name = element("import-name").value;
  showImportOverwrite(latestMetadata.some((item) => !item.name_redacted && item.name === name));
}

function sendBackupExport(vaultField, backupField) {
  return sendGated("export_backup", {}, { vaultPassphrase: vaultField, passphrase: backupField });
}

function sendRestoreBackup(vaultField, backupField, overwriteField) {
  return sendGated("restore_backup", { overwrite: Boolean(overwriteField.checked) }, { vaultPassphrase: vaultField, passphrase: backupField });
}

function sendSecretDelete(name, vaultField) {
  return sendGated("remove_secret", { name }, { vaultPassphrase: vaultField });
}

function sendImport(name, kind, valueField, vaultField) {
  const secrets = { value: valueField };
  if (vaultField && vaultField.value) secrets.vaultPassphrase = vaultField;
  return sendGated("import_secret", { name, kind }, secrets);
}

function sendSensitive(command, field, args, onSuccess) {
  let value = field.value;
  field.value = "";
  let request;
  try {
    request = invoke(command, { ...args, passphrase: value });
  } catch (failure) {
    setError(failure);
    return;
  } finally {
    value = "";
  }
  void run(async () => {
    await request;
    if (onSuccess) onSuccess();
  });
}

document.querySelectorAll("[data-view]").forEach((button) => button.addEventListener("click", () => showView(button.dataset.view)));
document.addEventListener("keydown", (event) => {
  if (event.key !== "Escape") return;
  if (!element("drawer").hidden) {
    event.preventDefault();
    closeDrawer(true);
  } else if (!element("export-backup").hidden) {
    event.preventDefault();
    clearBackupForm();
    element("show-backup").focus();
  } else if (!element("restore-backup").hidden) {
    event.preventDefault();
    clearRestoreForm();
    element("show-restore").focus();
  } else if (gatedApproval && !gatedBusy) {
    event.preventDefault();
    void cancelGatedApproval();
  }
});
element("theme").addEventListener("change", (event) => { document.documentElement.dataset.theme = event.target.value; });
element("filter").addEventListener("change", () => { rowSignature = null; showRows(); });
element("secret-search").addEventListener("input", () => { if (currentState) renderSecrets(currentState, latestMetadata); });
document.querySelectorAll("[data-secret-filter]").forEach((button) => button.addEventListener("click", () => {
  secretFilter = button.dataset.secretFilter;
  document.querySelectorAll("[data-secret-filter]").forEach((entry) => entry.setAttribute("aria-pressed", String(entry === button)));
  if (currentState) renderSecrets(currentState, latestMetadata);
}));
element("close-drawer").addEventListener("click", () => closeDrawer(true));
element("open-import").addEventListener("click", () => {
  selectedSecret = null;
  updateImportOverwrite();
  openDrawer("import", "Import secret", element("open-import"), element("import-name"));
});
element("quick-unlock").addEventListener("click", () => {
  showView("vault");
  openDrawer("unlock", "Unlock vault", element("quick-unlock"), element("passphrase"));
});
element("quick-lock").addEventListener("click", () => {
  if (gatedApproval) hideGatedApproval();
  void run(() => invoke("lock"));
});
element("delete-secret").addEventListener("click", () => {
  if (!selectedSecret || selectedSecret.name_redacted) return;
  element("delete-secret-form").hidden = false;
  element("delete-vault-passphrase").focus();
});
element("cancel-delete").addEventListener("click", clearDeleteForm);
element("delete-secret-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (!selectedSecret || selectedSecret.name_redacted) return;
  void sendSecretDelete(selectedSecret.name, element("delete-vault-passphrase"));
});
element("copy-command").addEventListener("click", () => {
  if (!selectedSecret || selectedSecret.name_redacted) return;
  const quoted = `'${selectedSecret.name.replace(/'/g, "'\\''")}'`;
  void Promise.resolve().then(() => navigator.clipboard.writeText(`bsv rm -- ${quoted}`))
    .then(() => { element("inspector-result").textContent = "CLI delete command copied."; })
    .catch(setError);
});
element("unlock").addEventListener("submit", (event) => {
  event.preventDefault();
  sendSensitive("unlock", element("passphrase"), {}, () => closeDrawer(false));
});
element("import-name").addEventListener("input", updateImportOverwrite);
element("import").addEventListener("submit", (event) => {
  event.preventDefault();
  void sendImport(element("import-name").value, element("import-kind").value, element("import-value"), element("import-vault-passphrase"));
});
element("show-backup").addEventListener("click", () => {
  clearRestoreForm();
  element("export-backup").hidden = false;
  element("backup-vault-passphrase").focus();
});
element("cancel-backup").addEventListener("click", () => {
  clearBackupForm();
  element("show-backup").focus();
});
element("show-restore").addEventListener("click", () => {
  clearBackupForm();
  element("restore-backup").hidden = false;
  element("restore-vault-passphrase").focus();
});
element("cancel-restore").addEventListener("click", () => {
  clearRestoreForm();
  element("show-restore").focus();
});
element("copy-gated-command").addEventListener("click", () => { void copyGatedCommand(); });
element("cancel-gated-approval").addEventListener("click", () => { void cancelGatedApproval(); });
element("gated-approval-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void submitGatedApproval();
});
element("verify").addEventListener("click", () => { void run(async () => {
  element("verify-result").textContent = "";
  await invoke("verify_chain");
  element("verify-result").textContent = "✓ Chain verified";
}); });
element("export-audit").addEventListener("click", () => { void exportAudit(); });
element("copy-audit-pubkey").addEventListener("click", () => {
  if (!auditKey) return;
  void copyText(auditKey, () => { element("export-result").textContent = "Audit public key copied."; });
});
element("export-backup").addEventListener("submit", (event) => {
  event.preventDefault();
  void sendBackupExport(element("backup-vault-passphrase"), element("backup-passphrase"));
});
element("restore-backup").addEventListener("submit", (event) => {
  event.preventDefault();
  void sendRestoreBackup(element("restore-vault-passphrase"), element("restore-passphrase"), element("restore-overwrite"));
});

async function runDrill() {
  if (drillRunning || preview || !connected) return;
  drillRunning = true;
  setAvailability();
  element("drill-result").textContent = "Drill running…";
  clearError();
  let completed = false;
  try {
    const receipt = await invoke("run_drill");
    completed = true;
    element("drill-result").textContent = `${receipt.passed && receipt.tripwire ? "PASS — tripwire killed the session." : "Drill did not pass."} Receipt ${receipt.seq}: ${receipt.hash}`;
    await refresh();
  } catch (failure) {
    if (!completed) element("drill-result").textContent = "Drill failed.";
    setError(failure);
  } finally {
    drillRunning = false;
    setAvailability();
  }
}

element("drill").addEventListener("click", () => { void runDrill(); });
element("preview-banner").hidden = !preview;
if (preview) element("drill-result").textContent = "Example only — PASS · tripwire killed the session. Receipt 131: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
setAvailability();
if (!preview) {
  void Promise.resolve().then(() => window.__TAURI__.event.listen("run-drill", () => { void runDrill(); }))
    .catch(setError);
}
void refresh().catch(setError);
setInterval(() => { void refresh().catch(setError); }, 1000);
