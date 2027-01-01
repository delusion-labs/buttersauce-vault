"use strict";

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { mkdtempSync, rmSync, writeFileSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join, resolve } = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const vm = require("node:vm");

const source = readFileSync("ui/app.js", "utf8");

function makeEl(tag) {
  const el = {
    tag, id: "", textContent: "", hidden: true, value: "", checked: false, className: "",
    disabled: false, dataset: {}, children: [], listeners: {},
    classList: { toggle() {} },
    content: { firstElementChild: { cloneNode: () => makeEl("svg") } },
    get options() { return this.children; },
    setAttribute() {},
    removeAttribute() {},
    replaceChildren(...items) { this.children = items; },
    append(...items) { for (const item of items) { item.parent = this; this.children.push(item); } },
    remove() { if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this); },
    querySelector() { return makeEl("button"); },
    querySelectorAll() { return []; },
    focus() {},
    addEventListener(type, fn) { this.listeners[type] = fn; },
    fire(type) { return this.listeners[type]({ preventDefault() {} }); }
  };
  return el;
}

function findAll(el, match) {
  return [el, ...el.children.flatMap((child) => findAll(child, () => true))].filter(match);
}

function textOf(el) {
  return [el.textContent, ...el.children.map(textOf)].join(" ");
}

function frontend(tauri) {
  const elements = new Map();
  const copied = [];
  const el = (id) => {
    if (!elements.has(id)) elements.set(id, Object.assign(makeEl("div"), { id }));
    return elements.get(id);
  };
  const context = vm.createContext({
    window: tauri ? { __TAURI__: tauri } : {},
    document: {
      getElementById: el,
      querySelectorAll: () => [],
      createElement: makeEl,
      createTextNode: (text) => Object.assign(makeEl("#text"), { textContent: text })
    },
    navigator: { clipboard: { writeText: async (text) => { copied.push(text); } } },
    btoa
  });
  const bootstrap = source.indexOf('\ndocument.querySelectorAll("[data-view]")');
  assert.notEqual(bootstrap, -1, "frontend bootstrap is present");
  vm.runInContext(source.slice(0, bootstrap), context);
  return { context, error: el("error"), el, copied, run: (code) => vm.runInContext(code, context) };
}

const tick = () => new Promise((resolve) => setImmediate(resolve));
const hexSig = "ab".repeat(64);
const signedFor = (id) => `bsvs1.${id}.ccdd.${hexSig}`;

function challenge(action, extra = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    challenge_id: "a1b2", vault_id: "vault-7", action, host: "api.github.com", repo: "org/repo",
    branch: "release", method: "POST", path_or_ref: "gh-prod", payload_sha256: "f0".repeat(32),
    session_id: null, requester_uid: 1234, issued_at: now, expires_at: now + 60,
    sign_command: "bsv-approver sign bsvc1.ZXhhbXBsZQ==", ...extra
  };
}

function assertShowsEveryField(container, c) {
  const text = textOf(container);
  for (const key of ["action", "host", "repo", "branch", "method", "path_or_ref", "payload_sha256",
    "requester_uid", "expires_at", "issued_at", "vault_id", "challenge_id"]) {
    assert.ok(text.includes(String(c[key])), `${key} is shown`);
  }
}

// Stands in for the Rust side, which holds the pending request.
function fakeBackend(handlers = {}) {
  const backend = {
    calls: [], held: null, approvals: [], rows: [], metadata: [],
    state: {
      initialized: true, unlocked: true, approvers_enrolled: 1, tier: "Pro", expired: false,
      license_expires_at: null, org_id: null, policy_seq: null, policy_expires_at: null,
      siem_enabled: false, siem_drop_count: 0, siem_config_error: null, siem_last_error: null,
      bwrap_version: "0.12.0", bwrap_supported: true
    },
    profiles: { profiles: [], org_constraints: null },
    count: (command) => backend.calls.filter((c) => c.command === command).length,
    hold(action) {
      backend.held = { status: "approval_required", challenge: challenge(action), remaining_ms: 60000 };
      return backend.held;
    }
  };
  const defaults = {
    status: () => backend.state, profiles: () => backend.profiles, ledger: () => backend.rows,
    list_metadata: () => backend.metadata, approvals: () => backend.approvals,
    audit_pubkey: () => "cd".repeat(32), pending_approval: () => backend.held,
    cancel_pending_approval: () => { backend.held = null; }, tray_state: () => null
  };
  backend.tauri = { core: { invoke: (command, args) => {
    backend.calls.push({ command, args });
    const handler = handlers[command] || defaults[command];
    try {
      if (!handler) throw `unexpected command ${command}`;
      return Promise.resolve(handler(args));
    } catch (failure) {
      return Promise.reject(failure);
    }
  } } };
  return backend;
}

test("UI does not use browser storage or remote resources", () => {
  const html = readFileSync("ui/index.html", "utf8");
  const css = readFileSync("ui/style.css", "utf8");
  assert.doesNotMatch(source, /\b(?:localStorage|sessionStorage|fetch|XMLHttpRequest|WebSocket|EventSource)\b/);
  assert.doesNotMatch(html, /(?:src|href)="https?:/);
  assert.doesNotMatch(css, /@import|url\s*\(/i);
});

test("Unix timestamps are rendered in seconds, not milliseconds", () => {
  const { context } = frontend(null);
  const actual = vm.runInContext("date(1704067200)", context);
  assert.equal(actual, new Date(1704067200000).toLocaleString());
});

test("standalone preview uses example data and refuses real actions", async () => {
  const { context } = frontend(null);
  const status = await vm.runInContext('previewInvoke("status")', context);
  assert.equal(status.org_id, "example-org");
  await assert.rejects(vm.runInContext('previewInvoke("run_drill")', context), /unavailable in Preview Mode/);
  await assert.rejects(vm.runInContext('previewInvoke("unlock")', context), /unavailable in Preview Mode/);
});

test("sensitive inputs are cleared immediately after one-way IPC invocation", () => {
  const calls = [];
  const { context, run } = frontend({ core: { invoke: (command, args) => {
    calls.push({ command, args });
    return new Promise(() => {});
  } } });
  context.field = { value: "private-canary" };
  run('sendSensitive("unlock", field, {})');
  assert.equal(context.field.value, "");
  assert.equal(calls.at(-1).command, "unlock");
  assert.equal(calls.at(-1).args.passphrase, "private-canary");

  context.field = { value: "private-canary" };
  context.overwrite = { value: "" };
  run('sendImport("example", "github", field, overwrite)');
  assert.equal(context.field.value, "");
  assert.equal(calls.at(-1).command, "import_secret");
  assert.deepEqual({ ...calls.at(-1).args }, { name: "example", kind: "github", value: "private-canary" });

  context.vaultField = { value: "current-vault-canary" };
  context.backupField = { value: "backup-export-canary" };
  run("sendBackupExport(vaultField, backupField)");
  assert.equal(context.vaultField.value, "");
  assert.equal(context.backupField.value, "");
  assert.equal(calls.at(-1).command, "export_backup");
  assert.deepEqual({ ...calls.at(-1).args }, { vaultPassphrase: "current-vault-canary", passphrase: "backup-export-canary" });

  context.vaultField = { value: "current-vault-canary" };
  run('sendSecretDelete("example", vaultField)');
  assert.equal(context.vaultField.value, "");
  assert.equal(calls.at(-1).command, "remove_secret");
  assert.deepEqual({ ...calls.at(-1).args }, { name: "example", vaultPassphrase: "current-vault-canary" });

  context.vaultField = { value: "current-vault-canary" };
  context.backupField = { value: "backup-export-canary" };
  run("sendRestoreBackup(vaultField, backupField, { checked: true })");
  assert.equal(context.vaultField.value, "");
  assert.equal(context.backupField.value, "");
  assert.equal(calls.at(-1).command, "restore_backup");
  assert.deepEqual({ ...calls.at(-1).args }, { overwrite: true, vaultPassphrase: "current-vault-canary", passphrase: "backup-export-canary" });
  assert.equal(calls.length, 5);
});

test("paired-device approval rejects unsigned allow and clears signature on submit", async () => {
  const calls = [];
  const { context, error, run } = frontend({ core: { invoke: (command, args) => {
    if (command === "decide_approval") calls.push({ command, args });
    return Promise.resolve({ ok: true });
  } } });

  // 1. Unsigned allow must NOT invoke decide_approval
  context.keyField = { value: "" };
  context.sigField = { value: "" };
  const unsignedOk = await run('sendSignedApproval("req-1", true, keyField, sigField)');
  assert.equal(unsignedOk, false);
  assert.equal(calls.length, 0);
  assert.match(error.textContent, /Ed25519 signature/);

  // 2. A raw signed allow invokes decide_approval with keyId + signature and clears sigField immediately
  context.keyField = { value: "key-abc" };
  context.sigField = { value: "deadbeef".repeat(16) };
  run('sendSignedApproval("req-1", true, keyField, sigField)');
  assert.equal(context.sigField.value, "");
  assert.equal(calls[0].command, "decide_approval");
  assert.equal(calls[0].args.approved, true);
  assert.equal(calls[0].args.keyId, "key-abc");
  assert.equal(calls[0].args.signature, "deadbeef".repeat(16));

  // 3. Deny invokes decide_approval with approved=false without signature
  run('sendSignedApproval("req-2", false, keyField, sigField)');
  assert.equal(calls[1].command, "decide_approval");
  assert.equal(calls[1].args.approved, false);

  // 4. A bsvs1 string is forwarded whole; one for another request is refused locally
  context.sigField = { value: signedFor("ffff") };
  assert.equal(await run('sendSignedApproval("req-3", true, null, sigField, null, "a1b2")'), false);
  assert.equal(calls.length, 2);
  context.sigField = { value: ` ${signedFor("a1b2")}\n` };
  run('sendSignedApproval("req-3", true, null, sigField, null, "a1b2")');
  assert.equal(context.sigField.value, "");
  assert.deepEqual({ ...calls[2].args }, { id: "req-3", approved: true, signed: signedFor("a1b2"), keyId: null, signature: null });
});

test("gated operations wait for a signature without keeping secrets in the WebView", async () => {
  const actions = { import_secret: "import", remove_secret: "rm", export_backup: "vault_export", restore_backup: "vault_restore" };
  const handlers = {
    complete_pending_approval: () => new Promise((resolve) => setTimeout(() => {
      const { action } = backend.held.challenge;
      backend.held = null;
      resolve({ status: "done", action, path: action === "vault_export" ? "/tmp/backup.json" : null });
    }, 5))
  };
  for (const [command, action] of Object.entries(actions)) handlers[command] = () => backend.hold(action);
  const backend = fakeBackend(handlers);
  const { context, el, copied, run } = frontend(backend.tauri);

  for (const [command, code, expected] of [
    ["import_secret", 'sendImport("gh-prod", "github", one, two)', /Secret imported/],
    ["remove_secret", 'sendSecretDelete("gh-prod", one)', /Secret deleted/],
    ["export_backup", "sendBackupExport(one, two)", /Backup saved: \/tmp\/backup\.json/],
    ["restore_backup", "sendRestoreBackup(one, two, { checked: false })", /Backup restored/]
  ]) {
    backend.calls.length = 0;
    context.one = { value: "first-secret-canary" };
    context.two = { value: "second-secret-canary" };
    const started = run(code);
    assert.equal(context.one.value, "");
    if (command !== "remove_secret") assert.equal(context.two.value, "");
    assert.equal(backend.calls[0].command, command);
    await started;

    assert.equal(el("gated-approval").hidden, false);
    assertShowsEveryField(el("gated-approval-fields"), backend.held.challenge);
    assert.equal(el("gated-sign-command").textContent, backend.held.challenge.sign_command);
    assert.ok(el("gated-approval-meaning").textContent.length > 0);
    assert.doesNotMatch(run("JSON.stringify(gatedApproval)"), /canary/);
    assert.equal(el("gated-result").textContent, "");

    await run("copyGatedCommand()");
    assert.equal(copied.at(-1), "bsv-approver sign bsvc1.ZXhhbXBsZQ==");

    el("gated-signature").value = signedFor("a1b2");
    const finished = run("submitGatedApproval()");
    assert.equal(el("gated-signature").value, "");
    assert.equal(await finished, true);
    const complete = backend.calls.find((c) => c.command === "complete_pending_approval");
    assert.deepEqual({ ...complete.args }, { challengeId: "a1b2", signed: signedFor("a1b2") });
    assert.equal(backend.count(command), 1, "the WebView never resends the request");
    assert.equal(el("gated-approval").hidden, true);
    assert.match(el("gated-result").textContent, expected);
  }
});

test("operations without an approver finish in one step", async () => {
  const backend = fakeBackend({
    export_backup: () => ({ status: "done", action: "vault_export", path: "/tmp/b.json" }),
    remove_secret: () => ({ status: "done", action: "rm", path: null })
  });
  const { context, el, run } = frontend(backend.tauri);
  context.one = { value: "zero-vault-pass" };
  context.two = { value: "zero-backup-pass" };
  await run("sendBackupExport(one, two)");
  assert.deepEqual({ ...backend.calls[0].args }, { vaultPassphrase: "zero-vault-pass", passphrase: "zero-backup-pass" });
  assert.match(el("gated-result").textContent, /\/tmp\/b\.json/);
  backend.calls.length = 0;
  context.one = { value: "zero-del-pass" };
  await run('sendSecretDelete("old-key", one)');
  assert.deepEqual({ ...backend.calls[0].args }, { name: "old-key", vaultPassphrase: "zero-del-pass" });
  assert.equal(backend.count("complete_pending_approval"), 0);
  assert.equal(run("gatedApproval"), null);
});

test("rejected approval signature displays a clean error and does not resend the request", async () => {
  const backend = fakeBackend({
    export_backup: () => backend.hold("vault_export"),
    complete_pending_approval: () => {
      backend.held = null;
      return { status: "failed", message: "DENIED_POLICY: invalid signature" };
    }
  });
  const { context, error, el, run } = frontend(backend.tauri);
  context.one = { value: "vault-secret-pass" };
  context.two = { value: "backup-secret-pass" };
  await run("sendBackupExport(one, two)");
  assert.equal(context.one.value, "");
  assert.equal(context.two.value, "");

  for (const [input, problem] of [["", /bsvs1/], ["bsvs1.a1b2.cc.dd", /bsvs1/], [signedFor("ffff"), /different approval request/]]) {
    el("gated-signature").value = input;
    assert.equal(await run("submitGatedApproval()"), false);
    assert.equal(el("gated-signature").value, "");
    assert.match(el("gated-approval-status").textContent, problem);
    assert.equal(el("gated-approval").hidden, false);
  }
  assert.equal(backend.count("complete_pending_approval"), 0);

  el("gated-signature").value = signedFor("a1b2");
  assert.equal(await run("submitGatedApproval()"), false);
  assert.equal(el("gated-signature").value, "");
  assert.equal(error.textContent, "DENIED_POLICY: invalid signature");
  assert.equal(el("gated-approval").hidden, true);
  assert.equal(el("gated-result").textContent, "");
  assert.equal(backend.count("export_backup"), 1);
});

test("cancel, expiry and locking discard a pending approval", async () => {
  const backend = fakeBackend({ remove_secret: () => backend.hold("rm") });
  const { error, el, run } = frontend(backend.tauri);
  const start = () => run('sendSecretDelete("gh-prod", { value: "pass" })');

  await start();
  await run("cancelGatedApproval()");
  assert.equal(backend.held, null);
  assert.equal(el("gated-approval").hidden, true);
  assert.equal(el("gated-sign-command").textContent, "");

  await start();
  run("gatedApproval.deadline = Date.now() - 1");
  await run("refresh()");
  assert.equal(backend.held, null);
  assert.match(error.textContent, /expired/);

  await start();
  backend.held = null;
  await run("refresh()");
  assert.equal(el("gated-approval").hidden, true);
  assert.match(error.textContent, /expired or was cancelled/);

  // A request Rust still holds reappears after the page reloads.
  backend.hold("rm");
  await run("refresh()");
  assert.equal(el("gated-approval").hidden, false);
  backend.state = { ...backend.state, unlocked: false };
  await run("refresh()");
  assert.equal(backend.held, null);
  assert.match(error.textContent, /locked/);
});

test("pending approval card shows every signed field and submits a bsvs1 signature", async () => {
  const backend = fakeBackend({ decide_approval: () => { backend.approvals = []; } });
  const c = challenge("run_session", { session_id: "sess-9", path_or_ref: "cmd=gh\u202e" });
  backend.approvals = [
    { id: "req-1", profile: "github,llm", argv0: "gh", requester_pid: 42, remaining_ms: 30000, challenge: c },
    { id: "req-2", profile: "llm", argv0: "node", requester_pid: 43, remaining_ms: 30000, challenge: null }
  ];
  const { el, copied, run } = frontend(backend.tauri);
  await run("refresh()");
  const [card, broken] = el("pending").children;
  assertShowsEveryField(card, { ...c, path_or_ref: "cmd=gh\\u{202e}" });
  assert.ok(textOf(card).includes("sess-9"));
  assert.ok(!textOf(card).includes("\u202e"));
  assert.ok(textOf(card).includes(c.sign_command));

  const buttons = (root) => findAll(root, (n) => n.tag === "button");
  assert.deepEqual(buttons(broken).map((b) => b.textContent), ["Deny"]);
  buttons(card).find((b) => b.textContent === "Copy command").fire("click");
  await tick();
  assert.equal(copied.at(-1), c.sign_command);

  const submit = buttons(card).find((b) => b.type === "submit");
  assert.equal(submit.dataset.blocked, "true");
  const input = findAll(card, (n) => n.id === "approval-sig-req-1")[0];
  input.value = signedFor("a1b2");
  input.fire("input");
  assert.equal(submit.dataset.blocked, "false");
  findAll(card, (n) => n.tag === "form")[0].fire("submit");
  assert.equal(input.value, "");
  await tick();
  const decided = backend.calls.find((call) => call.command === "decide_approval");
  assert.equal(decided.args.id, "req-1");
  assert.equal(decided.args.signed, signedFor("a1b2"));
  assert.equal(el("pending").children.length, 0);
});

test("daemon errors are shown verbatim and replacing a secret asks for the passphrase", async () => {
  const backend = fakeBackend({
    import_secret: () => { throw "INVALID: credential is too short (minimum 12 characters)"; },
    restore_backup: () => { throw "EXISTS: the vault already holds secrets; pass --overwrite to restore over them"; }
  });
  backend.metadata = [{ name: "taken", name_redacted: false, kind: "github", scopes: ["api.github.com"], fingerprint: null }];
  const { error, el, run } = frontend(backend.tauri);
  await run("refresh()");
  el("import-name").value = "taken";
  run("updateImportOverwrite()");
  assert.equal(el("import-overwrite").hidden, false);
  el("import-name").value = "fresh";
  run("updateImportOverwrite()");
  assert.equal(el("import-overwrite").hidden, true);

  await run('sendImport("fresh", "openai", { value: "tiny" }, { value: "" })');
  assert.equal(error.textContent, "INVALID: credential is too short (minimum 12 characters)");
  await run('sendRestoreBackup({ value: "a" }, { value: "b" }, { checked: false })');
  assert.match(error.textContent, /^EXISTS: the vault already holds secrets.*Overwrite existing secrets/);
});

test("audit public key and export result are shown, and a key failure stays contained", async () => {
  const backend = fakeBackend({
    export_audit: () => ({ path: "/home/u/audit", rows: 1200, segments: 3, pubkey: "cd".repeat(32) })
  });
  const { el, run } = frontend(backend.tauri);
  await run("refresh()");
  await run("refresh()");
  assert.equal(el("audit-pubkey").textContent, "cd".repeat(32));
  assert.equal(backend.count("audit_pubkey"), 1);
  await run("exportAudit()");
  assert.match(el("export-result").textContent, /1200 rows in 3 segments to \/home\/u\/audit/);
  assert.ok(el("export-result").textContent.includes(`bsv audit --verify '/home/u/audit' --pubkey ${"cd".repeat(32)}`));

  const failing = frontend(fakeBackend({ audit_pubkey: () => { throw "INTERNAL: Daemon request failed"; } }).tauri);
  await failing.run("refresh()");
  await tick();
  assert.equal(failing.run("connected"), true);
  assert.match(failing.el("audit-pubkey").textContent, /INTERNAL: Daemon request failed/);
});

test("new profiles and ledger events render without special cases", async () => {
  const backend = fakeBackend();
  backend.profiles = { profiles: [{ name: "future", hosts: [], methods: [], org_blocked_methods: [], restricted_paths: [] }], org_constraints: null };
  backend.rows = [
    { seq: 1, ts: 1, kind: "legacy", profile: null, host: null, method: null, path: null, reason: null },
    { seq: 2, ts: 2, kind: "deny", profile: "github,llm", host: "api.github.com", method: "GET", path: "/repos/*", reason: "reflected-secret" },
    { seq: 3, ts: 3, kind: "constructor", profile: null, host: null, method: null, path: null, reason: null }
  ];
  const { el, run } = frontend(backend.tauri);
  await run("refresh()");
  assert.match(textOf(el("profile-list")), /future/);
  const ledger = textOf(el("rows"));
  for (const expected of ["Legacy event", "Details withheld", "github,llm", "GET · api.github.com /repos/*", "reflected-secret", "constructor"]) {
    assert.ok(ledger.includes(expected), expected);
  }
  assert.deepEqual(el("filter").children.map((o) => o.value), ["legacy", "deny", "constructor"]);
  assert.equal(el("alert-rows").children.length, 1);
});

test("pluralization, destination formatting, and approval inputs meet accessibility and clarity checks", () => {
  const { context } = frontend(null);
  assert.equal(vm.runInContext('plural(1, "pending approval")', context), "1 pending approval");
  assert.equal(vm.runInContext('plural(2, "pending approval")', context), "2 pending approvals");
  assert.equal(vm.runInContext('formatDestination({ method: "POST", host: "[redacted]", path: "[redacted]" })', context), "POST · [redacted]");
  assert.equal(vm.runInContext('formatDestination({ method: "GET", host: "api.github.com", path: "/user" })', context), "GET · api.github.com /user");
  const html = readFileSync("ui/index.html", "utf8");
  assert.match(html, /<label for="gated-signature">/);
  assert.match(html, /id="gated-signature"[^>]*type="text"/);
  assert.doesNotMatch(html, /phone app|QR code|scan QR/i);
  assert.doesNotMatch(source, /phone app|QR code|scan QR/i);
  assert.doesNotMatch(source, /approvalGrant|approval_grant|submit_approval/);
});

test("markup matches v1.1.0 and every element the script uses exists", () => {
  const html = readFileSync("ui/index.html", "utf8");
  const version = JSON.parse(readFileSync("package.json", "utf8")).version;
  assert.equal(version, "1.1.0");
  assert.equal(JSON.parse(readFileSync("src-tauri/tauri.conf.json", "utf8")).version, version);
  assert.ok(html.includes(`Vault ${version}`));
  const kinds = html.match(/<select id="import-kind"[^>]*>(.*?)<\/select>/)[1];
  assert.deepEqual([...kinds.matchAll(/value="([^"]+)"/g)].map((m) => m[1]), ["github", "openai", "anthropic", "gemini", "openrouter"]);
  assert.match(html, /id="backup-hint"[^>]*>[^<]*at least 12 characters/);
  assert.match(html, /id="passphrase-hint"[^>]*>[^<]*at least 12 characters/);
  // Existing vaults may have shorter passphrases; the daemon enforces the rule.
  assert.doesNotMatch(html, /minlength/);
  for (const [, id] of source.matchAll(/element\("([^"]+)"\)/g)) {
    assert.ok(html.includes(`id="${id}"`), `#${id} exists in index.html`);
  }
});

test("design gate rejects banned patterns and permits only status-dot rounding", () => {
  const dir = mkdtempSync(join(tmpdir(), "bsv-ui-check-"));
  const script = resolve("../../scripts/check-ui-slop.sh");
  const check = () => spawnSync("sh", [script], { env: { ...process.env, BSV_UI_DIR: dir }, encoding: "utf8" });
  try {
    writeFileSync(join(dir, "tokens.css"), ":root { --radius-dot: 50%; --radius-control: 4px; }\n");
    writeFileSync(join(dir, "style.css"), ".status-dot { border-radius: var(--radius-dot); }\n");
    assert.equal(check().status, 0);
    for (const violation of [
      ".item { color: #3b82f6; }",
      ".item { background: linear-gradient(red, black); }",
      ".item { border-radius: 7px; }",
      ".item { border-radius: var(--radius-dot); }",
      ".eyebrow { color: inherit; }",
      ".item { box-shadow: 0 0 12px red; }",
      ".item { background: url(https://example.invalid/icon); }"
    ]) {
      writeFileSync(join(dir, "style.css"), violation);
      assert.notEqual(check().status, 0, violation);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
