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

function frontend(tauri) {
  const error = { textContent: "", hidden: true };
  const context = vm.createContext({
    window: tauri ? { __TAURI__: tauri } : {},
    document: { getElementById: () => error }
  });
  const bootstrap = source.indexOf('\ndocument.querySelectorAll("[data-view]")');
  assert.notEqual(bootstrap, -1, "frontend bootstrap is present");
  vm.runInContext(source.slice(0, bootstrap), context);
  return { context, error };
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
  const { context } = frontend({ core: { invoke: (command, args) => {
    calls.push({ command, args });
    return new Promise(() => {});
  } } });
  for (const [command, key, args] of [
    ["unlock", "passphrase", {}],
    ["import_secret", "value", { name: "example", kind: "github" }]
  ]) {
    context.field = { value: "private-canary" };
    context.args = args;
    vm.runInContext(`sendSensitive("${command}", field, args)`, context);
    assert.equal(context.field.value, "");
    const call = calls.at(-1);
    assert.equal(call.command, command);
    assert.equal(call.args[key], "private-canary");
  }
  context.vaultField = { value: "current-vault-canary" };
  context.backupField = { value: "backup-export-canary" };
  vm.runInContext('sendBackupExport(vaultField, backupField, null, { approvalGrant: "grant-xyz" })', context);
  assert.equal(context.vaultField.value, "");
  assert.equal(context.backupField.value, "");
  const backupCall = calls.at(-1);
  assert.equal(backupCall.command, "export_backup");
  assert.equal(backupCall.args.vaultPassphrase, "current-vault-canary");
  assert.equal(backupCall.args.passphrase, "backup-export-canary");
  assert.equal(backupCall.args.approvalGrant, "grant-xyz");
  assert.equal(calls.length, 3);
});

test("paired-device approval rejects unsigned allow and clears signature on submit", async () => {
  const calls = [];
  const { context, error } = frontend({ core: { invoke: (command, args) => {
    calls.push({ command, args });
    return Promise.resolve({ ok: true });
  } } });

  // 1. Unsigned allow must NOT invoke decide_approval
  context.keyField = { value: "" };
  context.sigField = { value: "" };
  const unsignedOk = await vm.runInContext('sendSignedApproval("req-1", true, keyField, sigField)', context);
  assert.equal(unsignedOk, false);
  assert.equal(calls.length, 0);
  assert.match(error.textContent, /Ed25519 signature/);

  // 2. Signed allow invokes decide_approval with keyId + signature and clears sigField immediately
  context.keyField = { value: "key-abc" };
  context.sigField = { value: "deadbeef".repeat(16) };
  vm.runInContext('sendSignedApproval("req-1", true, keyField, sigField)', context);
  assert.equal(context.sigField.value, "");
  assert.equal(calls[0].command, "decide_approval");
  assert.equal(calls[0].args.approved, true);
  assert.equal(calls[0].args.keyId, "key-abc");
  assert.equal(calls[0].args.signature, "deadbeef".repeat(16));

  // 3. Deny invokes decide_approval with approved=false without signature
  vm.runInContext('sendSignedApproval("req-2", false, keyField, sigField)', context);
  assert.equal(calls[1].command, "decide_approval");
  assert.equal(calls[1].args.approved, false);
});

test("paired-device async backup and delete flows preserve passphrases across await and clear DOM immediately", async () => {
  const calls = [];
  const { context } = frontend({ core: { invoke: (command, args) => {
    calls.push({ command, args });
    if (command === "submit_approval") {
      return new Promise((resolve) => setTimeout(() => resolve({ grant_id: "grant-async-42" }), 10));
    }
    if (command === "export_backup") {
      return Promise.resolve("/tmp/backup.json");
    }
    return Promise.resolve({ ok: true });
  } } });

  // 1. Async paired-device backup export
  context.vaultField = { value: "vault-pass-async" };
  context.backupField = { value: "backup-pass-async" };
  context.chField = { value: "ch-backup-1" };
  context.keyField = { value: "key-backup-1" };
  context.sigField = { value: "aabbccdd".repeat(16) };
  context.backupSaved = null;
  const backupPromise = vm.runInContext(
    'sendBackupExport(vaultField, backupField, (p) => { backupSaved = p; }, { challengeField: chField, keyField: keyField, sigField: sigField })',
    context
  );
  // DOM fields must be cleared synchronously before submit_approval resolves
  assert.equal(context.vaultField.value, "");
  assert.equal(context.backupField.value, "");
  assert.equal(context.sigField.value, "");
  await backupPromise;
  assert.equal(calls[0].command, "submit_approval");
  assert.equal(calls[0].args.challengeId, "ch-backup-1");
  assert.equal(calls[0].args.keyId, "key-backup-1");
  assert.equal(calls[0].args.signature, "aabbccdd".repeat(16));
  const exportCall = calls.find((c) => c.command === "export_backup");
  assert.ok(exportCall, "export_backup must be invoked after async submit_approval");
  assert.equal(exportCall.args.vaultPassphrase, "vault-pass-async");
  assert.equal(exportCall.args.passphrase, "backup-pass-async");
  assert.equal(exportCall.args.approvalGrant, "grant-async-42");
  assert.equal(context.backupSaved, "/tmp/backup.json");

  // 2. Async paired-device secret delete
  calls.length = 0;
  context.delVaultField = { value: "vault-pass-del" };
  context.delChField = { value: "ch-rm-1" };
  context.delKeyField = { value: "key-rm-1" };
  context.delSigField = { value: "11223344".repeat(16) };
  context.deletedOk = false;
  const delPromise = vm.runInContext(
    'sendSecretDelete("gh-prod", delVaultField, () => { deletedOk = true; }, { challengeField: delChField, keyField: delKeyField, sigField: delSigField })',
    context
  );
  assert.equal(context.delVaultField.value, "");
  assert.equal(context.delSigField.value, "");
  await delPromise;
  assert.equal(calls[0].command, "submit_approval");
  assert.equal(calls[0].args.challengeId, "ch-rm-1");
  const rmCall = calls.find((c) => c.command === "remove_secret");
  assert.ok(rmCall, "remove_secret must be invoked after async submit_approval");
  assert.equal(rmCall.args.name, "gh-prod");
  assert.equal(rmCall.args.vaultPassphrase, "vault-pass-del");
  assert.equal(rmCall.args.approvalGrant, "grant-async-42");
  assert.equal(context.deletedOk, true);

  // 3. 0-approver backup & delete send approvalGrant=null and still clear DOM immediately
  calls.length = 0;
  context.zeroVault = { value: "zero-vault-pass" };
  context.zeroBackup = { value: "zero-backup-pass" };
  await vm.runInContext("sendBackupExport(zeroVault, zeroBackup, null, {})", context);
  assert.equal(context.zeroVault.value, "");
  assert.equal(context.zeroBackup.value, "");
  const zeroExp = calls.find((c) => c.command === "export_backup");
  assert.equal(zeroExp.args.vaultPassphrase, "zero-vault-pass");
  assert.equal(zeroExp.args.passphrase, "zero-backup-pass");
  assert.equal(zeroExp.args.approvalGrant, null);

  calls.length = 0;
  context.zeroDelVault = { value: "zero-del-pass" };
  await vm.runInContext('sendSecretDelete("old-key", zeroDelVault, null, {})', context);
  assert.equal(context.zeroDelVault.value, "");
  const zeroRm = calls.find((c) => c.command === "remove_secret");
  assert.equal(zeroRm.args.name, "old-key");
  assert.equal(zeroRm.args.vaultPassphrase, "zero-del-pass");
  assert.equal(zeroRm.args.approvalGrant, null);
});

test("rejected paired-device approval displays clean error and skips export_backup/remove_secret", async () => {
  const calls = [];
  const { context, error } = frontend({ core: { invoke: (command, args) => {
    calls.push({ command, args });
    if (command === "submit_approval") {
      return Promise.reject("Daemon denied request by policy: invalid signature");
    }
    return Promise.resolve({ ok: true });
  } } });

  context.vaultField = { value: "vault-secret-pass" };
  context.backupField = { value: "backup-secret-pass" };
  context.chField = { value: "ch-bad" };
  context.keyField = { value: "key-bad" };
  context.sigField = { value: "00".repeat(64) };
  await vm.runInContext(
    "sendBackupExport(vaultField, backupField, null, { challengeField: chField, keyField: keyField, sigField: sigField })",
    context
  );
  assert.equal(context.vaultField.value, "");
  assert.equal(context.backupField.value, "");
  assert.equal(context.sigField.value, "");
  assert.equal(calls.filter((c) => c.command === "export_backup").length, 0);
  assert.match(error.textContent, /invalid signature/);
});

test("pluralization, destination formatting, and approval inputs meet accessibility and clarity checks", () => {
  const { context } = frontend(null);
  assert.equal(vm.runInContext('plural(1, "pending approval")', context), "1 pending approval");
  assert.equal(vm.runInContext('plural(2, "pending approval")', context), "2 pending approvals");
  assert.equal(vm.runInContext('formatDestination({ method: "POST", host: "[redacted]", path: "[redacted]" })', context), "POST · [redacted]");
  assert.equal(vm.runInContext('formatDestination({ method: "GET", host: "api.github.com", path: "/user" })', context), "GET · api.github.com /user");
  const html = readFileSync("ui/index.html", "utf8");
  assert.match(html, /id="backup-signature"[^>]*type="text"/);
  assert.match(html, /id="delete-signature"[^>]*type="text"/);
  assert.doesNotMatch(html, /phone app|QR code|scan QR/i);
  assert.doesNotMatch(source, /phone app|QR code|scan QR/i);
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
