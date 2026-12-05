import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { test } from "node:test";
import vm from "node:vm";
import { LOCAL_RECOVERY_KIT_REFERENCE_SCHEMA, MAX_RECOVERY_KIT_FILE_BYTES, readRecoveryKitFile, recoveryKitKind, RECOVERY_KIT_SIZE_MESSAGE } from "../capsules/home/browser/recovery-kit-file.js";

const source = readFileSync(new URL("../capsules/system/browser/system.js", import.meta.url), "utf8");
const controller = source.slice(
  source.indexOf("const RECOVERY_ROOT_CHECKED_SENTENCE"),
  source.indexOf("async function onRecoveryDownload("),
);
const recoveryImport = source.slice(
  source.indexOf("async function submitRecoveryImport("),
  source.indexOf("function recoveryImportPlan("),
);

function render(status) {
  const shown = {};
  const context = vm.createContext({
    recoverySaveLocalButton: {},
    recoveryProfileStatus: "ready",
    recoveryProfileRequired: false,
    readText: value => typeof value === "string" ? value.trim() : "",
    showRecoveryStatus: (text, tone) => { shown.status = text; shown.statusTone = tone; },
    showRecoveryNote: (text, tone) => { shown.note = text; shown.noteTone = tone; },
    setRecoveryButton: (label, disabled) => { shown.button = label; shown.disabled = disabled; },
  });
  vm.runInContext(`${controller}\nsetRecoveryStatus(${JSON.stringify(status)});`, context);
  shown.localExportVisible = context.recoverySaveLocalButton.hidden === false;
  return shown;
}

const ready = { recovery_configured: true, recovery_download_available: true, protection_configured: true, required_actions: [] };
const checked = "No unencrypted file was found in your protected Home folders, and each file there is labelled for this Home's current key. Each file's contents are checked when you open it.";

test("System offers a local archive save only when Runtime enables it", () => {
  assert.equal(render(ready).localExportVisible, false);
  assert.equal(render({ ...ready, local_archive_export_available: true }).localExportVisible, true);
});

test("an encrypted root states what start checked, and nothing more", () => {
  const shown = render({ ...ready, root_encrypted: true });
  assert.equal(shown.status, "");
  assert.ok(shown.note.startsWith(`${checked} Saves your Profile`), shown.note);
  assert.doesNotMatch(shown.note, /verified|authenticated|intact/);
  assert.equal(shown.button, "Download Recovery Kit");
  assert.ok(!render({ ...ready, root_encrypted: false }).note.includes(checked));
});

test("damaged files are named once with their action", () => {
  const action = "Documents/a.bin does not carry the label this Home writes on encrypted files.";
  const shown = render({
    ...ready,
    root_encrypted: true,
    objects_needing_attention: [{ path: "Documents/a.bin", problem: "label_unreadable", action }],
    objects_needing_attention_count: 3,
  });
  assert.equal(shown.status, "Needs attention");
  assert.equal(shown.note, `3 file(s) in your protected Home folders need attention: ${action} And 2 more.`);
  assert.equal(shown.button, "Download Recovery Kit");
  const one = render({
    ...ready,
    objects_needing_attention: [{ path: "Documents/a.bin", problem: "label_unreadable", action }],
    objects_needing_attention_count: 1,
  });
  assert.equal(one.note, `1 file(s) in your protected Home folders need attention: ${action}`);
});

test("a pending encryption step is explained", () => {
  const shown = render({ ...ready, root_encrypted: false, required_actions: ["finish_interrupted_principal_root_migration"] });
  assert.equal(shown.status, "Needs attention");
  assert.equal(shown.note, 'An earlier encryption step did not finish. Home will not start again until it is finished or undone. Reinstalling ElastOS does that and keeps your files. If the installer stops with "recovered an incomplete principal-root migration", run it once more.');
});

test("plaintext that arrived while Home runs is explained", () => {
  const encrypts = "Save your Recovery Kit and confirm with your passkey to encrypt them. One save takes at most 64 files and 64 MiB in total, each file up to 16 MiB. If more are waiting, move some out of your protected Home folders, save, then move them back and save again. Move a file over 16 MiB out and upload it again in Library (up to 100 MiB).";
  const shown = render({ ...ready, root_encrypted: false, required_actions: ["migrate_declared_plaintext_objects"] });
  assert.equal(shown.status, "Needs attention");
  assert.equal(shown.note, `Some files in your protected Home folders are not encrypted yet; until they are, Home will not start again. ${encrypts}`);
  assert.equal(shown.button, "Download Recovery Kit");
  // An unprotected root reports the same action; the start sentence is for protected roots only.
  const unprotected = render({ required_actions: ["migrate_declared_plaintext_objects"], protection_configured: false });
  assert.equal(unprotected.note, `Some files in your protected Home folders are not encrypted yet. ${encrypts}`);
});

test("a Home whose Profile needs backup still sees files needing attention", () => {
  const action = "Documents/a.bin does not carry the label this Home writes on encrypted files.";
  const shown = render({
    ...ready,
    required_actions: ["download_recovery_kit_with_profile"],
    objects_needing_attention: [{ path: "Documents/a.bin", problem: "label_unreadable", action }],
    objects_needing_attention_count: 1,
  });
  assert.equal(shown.status, "Profile needs backup");
  assert.equal(shown.note, `Save a new kit that includes your Profile. 1 file(s) in your protected Home folders need attention: ${action}`);
  assert.equal(shown.button, "Save complete Recovery Kit");
  assert.equal(render({ ...ready, required_actions: ["download_recovery_kit_with_profile"] }).note, "Save a new kit that includes your Profile.");
});

test("System Security reads both kit formats and keeps the password on the package request", async () => {
  const status = { principal_id: "person:owner", localhost_root: "localhost://owner" };
  const password = "fixture pass ".repeat(100).trim();
  const requests = [];
  const notes = [];
  let statusReads = 0;
  const picker = { files: [], value: "" };
  const context = vm.createContext({
    hasShellAccess: () => true,
    clearRecoveryPending() {},
    showRecoveryStatus() {},
    showRecoveryNote: message => notes.push(message),
    shellHeaders: () => ({}),
    fetchJson: async () => { statusReads++; return status; },
    LOCAL_RECOVERY_KIT_REFERENCE_SCHEMA, readRecoveryKitFile, recoveryKitKind,
    readText: value => typeof value === "string" ? value.trim() : "",
    recoveryDownloadPassword: () => password,
    pendingRecoveryImport: null,
    recoveryImportInput: picker,
    submitRecoveryImport: async body => { requests.push(structuredClone(body)); },
    recoveryImportIsComplete: () => true,
  });
  const handler = source.slice(source.indexOf("async function onRecoveryImport("), source.indexOf("async function onRecoveryAttach("));
  const plan = source.slice(source.indexOf("function recoveryImportPlan("), source.indexOf("async function exportFullRecoveryBundle("));
  const request = source.slice(source.indexOf("function fullRecoveryImportRequest("), source.indexOf("function recoveryImportSuccessMessage("));
  vm.runInContext(handler + plan + request, context);
  picker.files = [new Blob(["{"])];
  await context.onRecoveryImport({ target: picker });
  assert.equal(notes.at(-1), "Choose a valid full Recovery Kit JSON file.");
  const block = new Blob([" ".repeat(1024 * 1024)]);
  picker.files = [new Blob(['{"value":"', ...Array(MAX_RECOVERY_KIT_FILE_BYTES / block.size).fill(block), '"}'])];
  await context.onRecoveryImport({ target: picker });
  assert.equal(notes.at(-1), RECOVERY_KIT_SIZE_MESSAGE);
  assert.equal(statusReads, 0);
  assert.equal(requests.length, 0);
  for (const [field, schema] of [
    ["bundle", "elastos.full-recovery-bundle/v1"],
    ["package", "elastos.full-recovery-bundle.package/v1"],
  ]) {
    const kit = { schema, ...status, bundle_id: "fixture" };
    picker.files = [new Blob([" ".repeat(1024 * 1024), JSON.stringify(kit, null, 2)])];
    await context.onRecoveryImport({ target: picker });
    assert.deepEqual(requests.at(-1)[field], kit);
    assert.equal(requests.at(-1).password, field === "package" ? password : undefined);
  }
  assert.equal(requests.length, 2);
  for (const kind of ["bundle", "package"]) {
    const ref = { schema: LOCAL_RECOVERY_KIT_REFERENCE_SCHEMA, has_profile: false, kind, ...status, bytes: 64_000_000,
      sha256: "a".repeat(64), capability: "c".repeat(64), filename: "a".repeat(64) + ".json" };
    picker.files = [new Blob([JSON.stringify(ref)])];
    await context.onRecoveryImport({ target: picker });
    assert.deepEqual(requests.at(-1)[kind], ref);
    assert.equal(Object.hasOwn(requests.at(-1), "require_profile"), false);
    assert.equal(requests.at(-1).password, kind === "package" ? password : undefined);
  }
  assert.equal(requests.length, 4);
  context.recoveryDownloadPassword = () => "";
  context.recoveryPasswordInput = { focus() {} };
  await context.onRecoveryImport({ target: picker });
  assert.match(notes.at(-1), /Enter the Recovery Kit password/);
  assert.equal(requests.length, 4);
});

test("full Recovery Kit import sends a fresh passkey approval bound to the exact request", async () => {
  const approvals = [];
  const posts = [];
  const response = {
    schema: "elastos.full-recovery-bundle.import.response/v2",
    status: "imported",
    wallet_restore: { status: "complete", imported_count: 0 },
    runtime_audit: { status: "complete" },
  };
  const context = vm.createContext({
    apiHomeToken: "system-token",
    crypto: globalThis.crypto,
    TextEncoder,
    recoveryPasswordInput: null,
    readText: value => typeof value === "string" ? value.trim() : "",
    shellHeaders: extra => ({ "x-elastos-home-token": "system-token", ...extra }),
    requestPasskeyStepUp: async (operation, request) => {
      approvals.push({ operation, request: structuredClone(request) });
      return "fresh-import-proof";
    },
    fetchJson: async (url, init) => {
      posts.push({ url, ...init });
      return response;
    },
    refreshRecoveryStatus: async () => {},
    refreshSystemSummary: async () => {},
    refreshAccountList: async () => {},
    notifyHomeSummaryChanged: () => {},
    recoveryImportIsComplete: () => true,
    recoveryImportSuccessMessage: () => "Recovery Kit imported.",
    showRecoveryStatus: () => {},
    showRecoveryNote: () => {},
  });
  vm.runInContext(recoveryImport, context);
  const request = {
    schema: "elastos.full-recovery-bundle.import.request/v1",
    principal_id: "person:owner",
    localhost_root: "localhost://owner",
    reassign_to_current_principal: false,
    bundle: { schema: "elastos.full-recovery-bundle/v1", bundle_id: "fixture" },
  };

  await context.submitRecoveryImport(request);

  assert.deepEqual(approvals, [{
    operation: "auth.full-recovery-bundle.import",
    request: {
      schema: "elastos.full-recovery-bundle.import.step-up-intent/v1",
      request_sha256: "sha256:fd0fc10eedf101f1007c54da28c907e14ec14dc1996c28ebcf436a1041ca59d2",
    },
  }]);
  assert.equal(posts.length, 1);
  assert.equal(posts[0].url, "/api/auth/recovery/full-import");
  assert.equal(posts[0].headers["x-elastos-step-up-token"], "fresh-import-proof");
  assert.deepEqual(JSON.parse(posts[0].body), {
    ...request,
    package: null,
    password: null,
    did_recovery_proof: null,
  });

  approvals.length = 0;
  posts.length = 0;
  const largePackage = {
    schema: "elastos.full-recovery-bundle.package/v1",
    ciphertext: "a".repeat(128 * 1024),
  };
  await context.submitRecoveryImport({
    schema: request.schema,
    principal_id: request.principal_id,
    localhost_root: request.localhost_root,
    package: largePackage,
    password: "fixture password",
    reassign_to_current_principal: false,
  });
  assert.equal(approvals.length, 1);
  assert.equal(approvals[0].operation, "auth.full-recovery-bundle.import");
  assert.equal(approvals[0].request.schema, "elastos.full-recovery-bundle.import.step-up-intent/v1");
  assert.match(approvals[0].request.request_sha256, /^sha256:[0-9a-f]{64}$/);
  assert(JSON.stringify(approvals[0]).length < 1024, "large encrypted kits use a compact approval intent");
  assert.equal(JSON.parse(posts[0].body).package.ciphertext.length, 128 * 1024);

  const ref = { schema: LOCAL_RECOVERY_KIT_REFERENCE_SCHEMA, has_profile: false, kind: "bundle", bytes: 50_000_000,
    principal_id: request.principal_id, localhost_root: request.localhost_root, sha256: "a".repeat(64), capability: "c".repeat(64), filename: "a".repeat(64) + ".json" };
  await context.submitRecoveryImport({ ...request, bundle: ref });
  const body = posts.at(-1).body;
  assert.deepEqual(JSON.parse(body).bundle, ref);
  assert.equal(approvals.at(-1).request.request_sha256, "sha256:" + createHash("sha256").update(body).digest("hex"));
  assert(!JSON.stringify(approvals.at(-1)).includes(ref.capability));
});

test("recovery download restores status after a non-cancel failure", () => {
  const fragment = source.slice(
    source.indexOf("async function onRecoveryDownload("),
    source.indexOf("async function onRecoveryImport("),
  );
  assert.match(fragment, /recoveryStatusSnapshot/);
  assert.match(fragment, /showRecoveryStatus\("Error", "error"\)/);
});
