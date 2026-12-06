#!/usr/bin/env node
import assert from "node:assert/strict";
import { mkdirSync, readFileSync } from "node:fs";
import vm from "node:vm";
import { createHash, webcrypto } from "node:crypto";
import {readSigninChoice} from "../capsules/home/browser/wallet-signin-options.mjs";
import { ownerRecoveryCommand } from "../capsules/home/browser/owner-recovery-command.js";
import { LOCAL_RECOVERY_KIT_REFERENCE_SCHEMA, readRecoveryKitFile, recoveryKitKind, RECOVERY_KIT_SIZE_MESSAGE } from "../capsules/home/browser/recovery-kit-file.js";
import { resolve } from "node:path";
import { importProductSmokePlaywright, productSmokeLaunchOptions } from "./product-smoke-browser.mjs";
import { windowTestOptions } from "./lib/walletconnect-window-resources.mjs";

// Import the new dependency itself; the existing passkey VM exercises the full auth file.
const previousDocument = globalThis.document;
const previousWindow = globalThis.window;
globalThis.window = { addEventListener() {} };
globalThis.document = { querySelector: () => null };
const { createHomeWalletSignin } = await import("../capsules/home/browser/wallet-signin-view.mjs");
const { SYSTEM_APP_ID } = await import("../capsules/home/browser/shell-core.js");
if (previousDocument === undefined) delete globalThis.document;
else globalThis.document = previousDocument;
if (previousWindow === undefined) delete globalThis.window;
else globalThis.window = previousWindow;

const source = readFileSync(new URL("../capsules/home/browser/shell-auth.js", import.meta.url), "utf8")
  .replace(/^import\s*\{[\s\S]*?\}\s*from\s*"[^"]+";\n/gm, "")
  .replace(/export /g, "");
const key = "elastos.home.pending-registration/v1";
const grant = { schema: "elastos.auth.passkey.verify/v2", principal_id: "owner",
  session_id: "one-session", home_token: "one-grant" };
const recoveryBundle = { schema: "elastos.full-recovery-bundle/v1", principal_id: "original", localhost_root: "root",
  people_identity: { profile_authority_bundle: { signed_profile: "fixture-profile-material" } } };
function stagedKit(kind, hasProfile) {
  return { schema: LOCAL_RECOVERY_KIT_REFERENCE_SCHEMA, kind, has_profile: hasProfile,
    principal_id: "fixture", localhost_root: "localhost://fixture", bytes: 64_000_000,
    sha256: "a".repeat(64), filename: "a".repeat(64) + ".json", capability: "c".repeat(64) };
}
const tick = () => new Promise(resolve => setImmediate(resolve));
const settle = async () => {
  for (let index = 0; index < 8; index += 1) {
    await tick();
  }
  await new Promise(resolve => setTimeout(resolve, 15));
};

function fixture({ guest = false, purpose = "create", terminalLoss = false, ownerRecovery = false } = {}) {
  const values = new Map();
  const requests = [];
  const writes = [];
  let authorityToken = "";
  let verified = false, acknowledged = false, creates = 0, gets = 0, now = 1000000;
  let writeFailure = false, readFailure = false, removeFailure = false;
  let beforeBegin = () => {}, afterBegin = () => {}, afterCreate = () => {};
  let responseMode = "lost";
  let importResult = null;
  let ownerClaimed = false;
  const intent = purpose === "create" ? { purpose, public_name: "Owner" } : { purpose };
  const passkeyName = `${purpose === "create" && !ownerRecovery ? "Owner" : "Account recovery"} · ElastOS Home (home.test)`;
  const storage = {
    getItem(name) { if (readFailure) throw Error("storage denied"); return values.get(name) ?? null; },
    setItem(name, value) { if (writeFailure) throw Error("storage full"); values.set(name, String(value)); writes.push(String(value)); },
    removeItem(name) { if (removeFailure) throw Error("storage denied"); values.delete(name); },
  };
  // Browser-local wallet hints have a separate lifetime from pending registration.
  const signinValues = new Map();
  const signinStorage = {
    getItem(name) { return signinValues.get(name) ?? null; },
    setItem(name, value) { signinValues.set(name, String(value)); },
    removeItem(name) { signinValues.delete(name); },
  };
  function reload() {
    const elements = new Map();
    const element = id => {
      if (!elements.has(id)) {
        const listeners = new Map();
        elements.set(id, {
          value: "", hidden: false, checked: false, dataset: {}, textContent: "", disabled: false,
          style: { removeProperty() {}, setProperty() {} },
          classList: { add() {}, remove() {} }, setAttribute() {},
          addEventListener(type, callback) { listeners.set(type, callback); },
          emit(type) { if (!this.disabled) listeners.get(type)?.({ target: this }); },
          click() { this.clicked = (this.clicked || 0) + 1; },
          focus() { this.focused = true; },
        });
      }
      return elements.get(id);
    };
    let opened = null;
    const context = vm.createContext({
      SYSTEM_APP_ID, LOCAL_RECOVERY_KIT_REFERENCE_SCHEMA, readRecoveryKitFile, recoveryKitKind, RECOVERY_KIT_SIZE_MESSAGE,
      ownerRecoveryCommand, createHomeWalletSignin, readSigninChoice:()=>readSigninChoice(signinStorage), location: { origin: "https://home.test", hostname: "home.test" },
      document: { querySelector: element, querySelectorAll: () => [], getElementById: id => element("#" + id), body: element("body") },
      window: { PublicKeyCredential: {}, location: { protocol: "https:" }, sessionStorage: storage, atob, btoa,
        addEventListener() {}, clearTimeout() {}, setTimeout() {}, setInterval() { return 1; }, clearInterval() {} },
      navigator: { credentials: { async create(options) {
        creates++;
        assert.equal(options.publicKey.user.name, passkeyName);
        assert.equal(options.publicKey.user.displayName, passkeyName);
        assert.deepEqual(Array.from(new Uint8Array(options.publicKey.user.id)), [1]);
        await afterCreate();
        return { id: "credential", rawId: new Uint8Array([1]).buffer, type: "public-key", authenticatorAttachment: "cross-platform",
          response: { clientDataJSON: new Uint8Array([2]).buffer, attestationObject: new Uint8Array([3]).buffer,
            getTransports: () => ["hybrid"] } };
      }, async get() {
        gets++;
        return { id: "existing", rawId: new Uint8Array([1]).buffer, type: "public-key",
          response: { clientDataJSON: new Uint8Array([2]).buffer, authenticatorData: new Uint8Array([3]).buffer,
            signature: new Uint8Array([4]).buffer, userHandle: null } };
      } } },
      Date: class extends Date { static now() { return now; } }, crypto: webcrypto, Uint8Array, ArrayBuffer, TextEncoder, AbortController, AbortSignal, atob, btoa,
      setHomeAuthorityToken(value) {authorityToken=value||"";}, getHomeAuthorityToken() {return authorityToken;}, clearHomeAuthorityToken() {authorityToken="";},
      async fetchJson(path, options = {}) {
        requests.push({ path, options });
        if (path.startsWith("/api/auth/owner-recovery/")) {
          assert.equal(options.method, "POST");
          assert.equal(options.headers["x-elastos-owner-recovery"], "terminal-code");
          if (path.endsWith("/begin")) return { schema: "elastos.auth.passkey.register.begin/v1", ceremony_id: "recovery",
            options: { publicKey: { challenge: "AQ", user: { id: "AQ", name: passkeyName, displayName: passkeyName }, excludeCredentials: [] } } };
          const request = JSON.parse(options.body);
          assert.deepEqual(Object.keys(request).sort(), request.package
            ? ["ceremony_id", "package", "password", "require_profile", "response"] : ["bundle", "ceremony_id", "require_profile", "response"]);
          assert.equal(request.require_profile, true);
          assert.equal(request.ceremony_id, "recovery");
          if (responseMode === "rejected") { const error = Error("not accepted"); error.status = 403; throw error; }
          return grant;
        }
        if (path === "/api/auth/passkey-step-up/begin") {
          assert.equal(options.method, "POST");
          return {
            schema: "elastos.auth.passkey-step-up.begin.result/v1",
            ceremony_id: "approve-import",
            options: { publicKey: { challenge: "AQ" } },
          };
        }
        if (path === "/api/auth/passkey-step-up/complete") {
          assert.equal(options.method, "POST");
          return {
            schema: "elastos.auth.passkey-step-up.complete.result/v1",
            step_up_token: "approved-import",
          };
        }
        if (path === "/api/auth/recovery/status") return { principal_id: "owner", localhost_root: "temporary-root" };
        if (path === "/api/auth/recovery/full-import") {
          assert.equal(options.headers["x-elastos-home-token"], grant.home_token);
          assert.equal(options.headers["x-elastos-step-up-token"], "approved-import");
          const request = JSON.parse(options.body);
          assert.equal(request.reassign_to_current_principal, true);
          assert.equal(request.require_profile, true);
          if (request.bundle && request.bundle.schema !== LOCAL_RECOVERY_KIT_REFERENCE_SCHEMA) assert.equal(request.bundle.people_identity.profile_authority_bundle.signed_profile, "fixture-profile-material");
          if (importResult) return importResult(request, options);
          return { schema: "elastos.full-recovery-bundle.import.response/v2", home_token: grant.home_token,
            people_identity_restore: { status: "restored", profile_did: "original-profile" },
            wallet_restore: { status: "complete" }, runtime_audit: { status: "complete" } };
        }
        if (path === "/api/auth/sessions/refresh") return grant;
        if (path === "/api/apps/home/summary") return { authority: { signed_in: true },
          identity: { profile_readiness: { status: "ready" }, profile: { display_name: "Original Person" } } };
        if (path.endsWith("/status")) return { registered: guest || verified || ownerRecovery,
          owner_setup_pending: !guest && verified && !terminalLoss && !acknowledged, guest_registration_enabled: guest };
        if (path.includes("/authenticate/")) {
          assert.equal(options.method, "POST");
          if (path.endsWith("/begin")) {
            assert.match(options.headers["x-elastos-passkey-secret"], /^[0-9a-f]{64}$/);
            return { ceremony_id: "existing-signin", options: { publicKey: { challenge: "AQ", allowCredentials: [] } } };
          }
          assert.equal(JSON.parse(options.body).ceremony_id, "existing-signin");
          return grant;
        }
        if (path.endsWith("/begin")) {
          assert.equal(options.headers["x-elastos-owner-enrollment"], guest || ownerClaimed ? undefined : "operator-secret");
          beforeBegin(options);
          assert.equal(options.method, "POST");
          assert.equal(options.headers["content-type"], "application/json");
          assert.deepEqual(JSON.parse(options.body), { intent });
          ownerClaimed = true;
          afterBegin();
          return { schema: "elastos.auth.passkey.register.begin/v1", ceremony_id: "ceremony",
            options: verified ? null : { publicKey: { challenge: "AQ", user: { id: "AQ", name: passkeyName, displayName: passkeyName }, excludeCredentials: [] } } };
        }
        assert.ok(path.endsWith("/complete"));
        const request = JSON.parse(options.body);
        assert.deepEqual(request.intent, intent);
        assert.deepEqual(Object.keys(request).sort(), Object.hasOwn(request, "response")
          ? ["ceremony_id", "intent", "response"] : ["ceremony_id", "intent"]);
        if (!Object.hasOwn(request, "response")) assert.equal(verified && !guest, true);
        assert.equal(request.ceremony_id, "ceremony");
        assert.equal(options.headers["content-type"], "application/json");
        verified = true;
        if (responseMode === "lost") throw Error("response lost after verification");
        if (responseMode === "rejected") { const error = Error("completion rejected"); error.status = 422; throw error; }
        if (responseMode === "malformed") return {};
        acknowledged = true;
        return grant;
      },
    });
    vm.runInContext(source + "\nglobalThis.fixture = { showHomeUnlock, bindHomeUnlock, runPasskeyCreate, runOwnerRecovery, selectRecoveryKit };", context);
    const api = context.fixture;
    api.bindHomeUnlock();
    const onOpen = (response, flow) => { opened = JSON.parse(JSON.stringify({ response, flow })); };
    return { element, api, opened: () => opened, async show() { await api.showHomeUnlock(onOpen); },
      async selectKit(bundle = recoveryBundle) {
        element("#home-recovery-file").files = [{ name: "my-recovery-kit.json", size: 100, text: async () => JSON.stringify(bundle) }];
        await api.selectRecoveryKit();
      },
      async choose() {
        if (guest && !values.has(key)) element("#home-unlock-secondary").emit("click");
        element("#home-unlock-name").value = "Owner";
        element("#home-owner-token").value = "operator-secret";
        const radio = element("#home-enrollment-" + purpose);
        radio.checked = true;
        radio.emit("change");
        if (purpose === "recover") {
          element("#home-recovery-file").files = [{ size: 100, text: async () => JSON.stringify(recoveryBundle) }];
          await api.selectRecoveryKit();
        }
      } };
  }
  return { reload, values, requests, writes, intent, importResponse: fn => { importResult = fn; }, creates: () => creates, gets: () => gets, advance: delta => { now += delta; },
    setWriteFailure: value => { writeFailure = value; }, setReadFailure: value => { readFailure = value; },
    setRemoveFailure: value => { removeFailure = value; }, afterBegin: fn => { afterBegin = fn; },
    beforeBegin: fn => { beforeBegin = fn; },
    afterCreate: fn => { afterCreate = fn; }, response: mode => { responseMode = mode; } };
}

for (const guest of [false, true]) for (const purpose of ["create", "recover"]) for (const terminalLoss of [false, true]) {
  const f = fixture({ guest, purpose, terminalLoss });
  let home = f.reload();
  await home.show();
  await home.choose();
  assert.equal(home.element("#home-unlock-name").hidden, purpose === "recover");
  f.afterBegin(() => { home.element("#home-unlock-name").value = "Changed after begin"; });
  home.element("#home-unlock-primary").emit("click");
  await settle();
  assert.match(home.element("#home-unlock-status").textContent, /response lost/);
  assert.equal(f.creates(), 1);
  const saved = f.values.get(key);
  const completion = f.requests.find(r => r.path.endsWith("/complete") && !r.path.includes("/passkey-step-up/")).options.body;
  assert.ok(!/operator-secret|one-grant|home_token|session_id/.test(saved));
  assert.deepEqual(JSON.parse(saved).intent, f.intent);
  f.advance(600000);
  f.response("ok");
  home = f.reload();
  await home.show();
  assert.equal(home.element("#home-unlock-primary").textContent, purpose === "recover" ? "Choose Recovery Kit" : "Resume setup");
  if (purpose === "recover") await home.selectKit();
  assert.equal(home.element("#home-unlock-title").textContent, "Resume setup");
  assert.equal(home.element("#home-unlock-secondary").hidden, false);
  assert.equal(home.element("#home-unlock-secondary").textContent, "Back to sign in");
  home.element("#home-unlock-primary").emit("click");
  await settle();
  assert.equal(f.creates(), 1);
  assert.equal(f.requests.filter(r => r.path.endsWith("/begin") && !r.path.includes("/passkey-step-up/")).length, 1);
  assert.equal(f.requests.filter(r => r.path.endsWith("/complete") && !r.path.includes("/passkey-step-up/"))[1].options.body, completion);
  assert.deepEqual(home.opened(), { response: grant, flow: { enrollmentPurpose: purpose } });
  assert.equal(f.values.size, 0);
  assert.equal(new Set(f.writes.map(raw => JSON.parse(raw).expires_at)).size, 1, "retry extended retention");
}

for (const invalid of ["", "bad/name", "bad\\name", "bad\u0000name", "bad\u0085name", "bad\u009fname", "x".repeat(65), "é".repeat(33)]) {
  const f = fixture(), home = f.reload();
  await home.show(); await home.choose();
  home.element("#home-unlock-name").value = invalid;
  await assert.rejects(home.api.runPasskeyCreate(), /display name/);
  assert.equal(f.creates(), 0);
  assert.equal(f.requests.filter(r => r.path.endsWith("/begin")).length, 0);
}

for (const guest of [false, true]) for (const purpose of ["create", "recover"]) {
  const f = fixture({ guest, purpose }), original = f.reload();
  await original.show(); await original.choose();
  f.afterCreate(() => new Promise(() => {}));
  void original.api.runPasskeyCreate();
  await tick();
  const pending = JSON.parse(f.values.get(key));
  assert.equal(pending.ceremony_id, "ceremony");
  assert.equal(pending.response, null);
  assert.equal(f.requests.filter(r => r.path.endsWith("/complete")).length, 0);
  const beforeRetryWrites = f.writes.length;
  f.advance(600000); f.afterCreate(() => {}); f.response("ok");
  const resumed = f.reload(); await resumed.show();
  assert.equal(f.requests.filter(r => r.path.endsWith("/begin")).length, 1, "reload must wait for explicit Resume");
  if (purpose === "recover") await resumed.selectKit();
  await resumed.api.runPasskeyCreate();
  assert.equal(f.requests.filter(r => r.path.endsWith("/begin") && !r.path.includes("/passkey-step-up/")).length, 2);
  assert.equal(f.creates(), 2, "only explicit Resume may start the second prompt");
  assert.deepEqual(resumed.opened(), { response: grant, flow: { enrollmentPurpose: purpose } });
  assert.equal(new Set(f.writes.slice(0, beforeRetryWrites).map(raw => JSON.parse(raw).expires_at)).size, 1);
  assert.equal(new Set(f.writes.slice(beforeRetryWrites).map(raw => JSON.parse(raw).expires_at)).size, 1);
}

for (const guest of [false, true]) {
  const f = fixture({ guest }), home = f.reload();
  await home.show(); await home.choose();
  home.element("#home-unlock-name").value = "Person";
  f.beforeBegin(options => {
    assert.equal(JSON.parse(options.body).intent.public_name, "Person");
    const error = Error("Choose a public display name"); error.status = 422; throw error;
  });
  await assert.rejects(home.api.runPasskeyCreate(), { message: "Choose a different display name." });
  assert.equal(f.creates(), 0);
  assert.equal(f.values.size, 0, "definitive pre-begin input rejection releases only local unverified setup");
  assert.equal(home.element("#home-unlock-name").disabled, false);
  assert.equal(home.element("#home-enrollment-recover").disabled, false);
  home.element("#home-unlock-name").value = "Owner";
  // A rejected begin did not establish a claim; the operator can re-enter it.
  if (!guest) {
    assert.equal(home.element("#home-owner-token").value, "", "rejected begin must clear the entered secret");
    home.element("#home-owner-token").value = "operator-secret";
  }
  f.beforeBegin(() => {}); f.response("ok");
  await home.api.runPasskeyCreate();
  assert.equal(f.creates(), 1);
  assert.deepEqual(home.opened(), { response: grant, flow: { enrollmentPurpose: "create" } });
}

for (const guest of [false, true]) for (const status of [undefined, 403, 500]) {
  const f = fixture({ guest }), home = f.reload();
  await home.show(); await home.choose();
  f.afterBegin(() => { const error = Error("begin reply unavailable"); error.status = status; throw error; });
  await assert.rejects(home.api.runPasskeyCreate(), /begin reply unavailable/);
  const pending = JSON.parse(f.values.get(key));
  const beforeRetryWrites = f.writes.length;
  f.advance(600000); f.afterBegin(() => {}); f.response("ok");
  const resumed = f.reload(); await resumed.show();
  await resumed.api.runPasskeyCreate();
  assert.equal(f.creates(), 1);
  assert.deepEqual(f.requests.filter(r => r.path.endsWith("/begin")).map(r => JSON.parse(r.options.body)),
    [{ intent: pending.intent }, { intent: pending.intent }]);
  assert.equal(new Set(f.writes.slice(0, beforeRetryWrites).map(raw => JSON.parse(raw).expires_at)).size, 1);
  assert.equal(new Set(f.writes.slice(beforeRetryWrites).map(raw => JSON.parse(raw).expires_at)).size, 1);
}

for (const raw of ["{", "x".repeat(65537), JSON.stringify({ schema: key, home_token: "forbidden" })]) {
  const f = fixture(); f.values.set(key, raw);
  const home = f.reload(); await home.show();
  assert.match(home.element("#home-unlock-status").textContent, /invalid/);
  assert.equal(home.element("#home-enrollment-dismiss").hidden, true);
  assert.equal(home.element("#home-unlock-primary").textContent, "Dismiss");
  await assert.rejects(home.api.runPasskeyCreate(), /invalid/);
  assert.equal(f.creates(), 0);
  assert.equal(f.values.get(key), raw);
  home.element("#home-unlock-primary").emit("click"); await tick();
  assert.equal(f.values.size, 0);
}

{
  const f = fixture(), home = f.reload();
  await home.show(); await home.choose();
  await assert.rejects(home.api.runPasskeyCreate(), /response lost/);
  const saved = f.values.get(key);
  f.advance(12 * 60 * 60 * 1000 + 1);
  const next = f.reload(); await next.show();
  assert.match(next.element("#home-unlock-status").textContent, /expired/);
  await assert.rejects(next.api.runPasskeyCreate(), /expired/);
  assert.equal(f.creates(), 1);
  assert.equal(f.values.get(key), saved);
  next.element("#home-unlock-primary").emit("click"); await tick();
  assert.equal(f.values.size, 0);
  next.element("#home-unlock-name").value = "Owner";
  f.response("ok");
  await next.api.runPasskeyCreate();
  assert.equal(f.creates(), 1, "dismissed expired retry created another owner credential");
  assert.deepEqual(next.opened(), { response: grant, flow: { enrollmentPurpose: "create" } });
}

for (const guest of [false, true]) for (const [name, reason] of [["NotAllowedError", "cancelled"], ["AbortError", "timed out"]]) {
  const f = fixture({ guest }), home = f.reload();
  await home.show(); await home.choose();
  f.afterCreate(() => { const error = Error(reason); error.name = name; throw error; });
  await assert.rejects(home.api.runPasskeyCreate(), error => {
    assert.match(error.message, /^No passkey was saved\. .*Windows Hello.*security key\. Then choose Resume setup\.$/);
    assert.doesNotMatch(error.message, new RegExp(reason));
    return true;
  });
  const pending = JSON.parse(f.values.get(key));
  assert.equal(pending.ceremony_id, null);
  assert.equal(pending.response, null);
  assert.equal(f.requests.filter(r => r.path.endsWith("/complete")).length, 0);
  f.afterCreate(() => {});
  await assert.rejects(home.api.runPasskeyCreate(), /response lost/);
  assert.equal(f.creates(), 2);
  assert.equal(new Set(f.writes.map(raw => JSON.parse(raw).expires_at)).size, 1);
}
{
  const f = fixture(), home = f.reload();
  await home.show(); await home.choose();
  await assert.rejects(home.api.runPasskeyCreate(), /response lost/);
  const pending = JSON.parse(f.values.get(key));
  pending.response = null;
  f.values.set(key, JSON.stringify(pending));
  f.response("ok");
  const next = f.reload(); await next.show();
  await next.api.runPasskeyCreate();
  assert.equal(f.creates(), 1, "verified owner resume created another passkey");
}
{
  const f = fixture({ purpose: "recover" }), home = f.reload();
  await home.show(); await home.choose();
  assert.match(home.element("#home-unlock-copy").textContent, /Recovery Kit/);
  const create = home.element("#home-enrollment-create");
  create.checked = true; create.emit("change");
  assert.equal(home.element("#home-unlock-name").hidden, false);
  assert.doesNotMatch(home.element("#home-unlock-copy").textContent, /Recovery Kit/);
  assert.match(home.element("#home-unlock-copy").textContent, /saved on this computer, a phone or a security key/);
}
for (const field of ["ceremony", "id", "rawId", "clientDataJson", "attestationObject", "name", "c1-start", "c1-end", "extra", "transports", "attachment"]) {
  const f = fixture(), home = f.reload();
  await home.show(); await home.choose();
  await assert.rejects(home.api.runPasskeyCreate(), /response lost/);
  const pending = JSON.parse(f.values.get(key));
  if (field === "transports") pending.response.response.transports = Array(9).fill("hybrid");
  else if (field === "attachment") pending.response.authenticatorAttachment = "x".repeat(65);
  else if (field === "ceremony") pending.ceremony_id = "x".repeat(129);
  else if (field === "id" || field === "rawId") pending.response[field] = "x".repeat(8193);
  else if (field === "name") pending.intent.public_name = "é".repeat(33);
  else if (field === "c1-start") pending.intent.public_name = "bad\u0080name";
  else if (field === "c1-end") pending.intent.public_name = "bad\u009fname";
  else if (field === "extra") pending.operator_claim = "forbidden";
  else pending.response.response[field] = "x".repeat(field === "clientDataJson" ? 4097 : 32769);
  f.values.set(key, JSON.stringify(pending));
  const next = f.reload(); await next.show();
  await assert.rejects(next.api.runPasskeyCreate(), /invalid/);
  assert.equal(f.creates(), 1);
  assert.equal(f.requests.filter(r => r.path.endsWith("/complete")).length, 1);
}
for (const guest of [false, true]) {
  const f = fixture({ guest }), home = f.reload();
  await home.show(); await home.choose(); f.response("rejected");
  await assert.rejects(home.api.runPasskeyCreate(), /completion rejected/);
  const saved = f.values.get(key);
  assert.ok(JSON.parse(saved).response, "completion rejection discarded the credential response");
  assert.deepEqual(JSON.parse(saved).response.response.transports, ["hybrid"]);
  assert.equal(JSON.parse(saved).response.authenticatorAttachment, "cross-platform");
  const completion = f.requests.find(r => r.path.endsWith("/complete")).options.body;
  f.advance(600000); f.response("ok");
  const resumed = f.reload(); await resumed.show(); await resumed.api.runPasskeyCreate();
  assert.equal(f.creates(), 1);
  assert.equal(f.requests.filter(r => r.path.endsWith("/begin")).length, 1);
  assert.equal(f.requests.filter(r => r.path.endsWith("/complete"))[1].options.body, completion);
  assert.equal(new Set(f.writes.map(raw => JSON.parse(raw).expires_at)).size, 1);
}
for (const stage of ["before-begin", "after-create"]) {
  const f = fixture(), home = f.reload();
  await home.show(); await home.choose();
  if (stage === "before-begin") f.setWriteFailure(true);
  else f.afterCreate(() => f.setWriteFailure(true));
  await assert.rejects(home.api.runPasskeyCreate(), /cannot save/);
  assert.equal(f.creates(), stage === "before-begin" ? 0 : 1);
  assert.equal(f.requests.filter(r => r.path.endsWith("/complete")).length, 0);
  f.setWriteFailure(false); f.afterCreate(() => {});
  await assert.rejects(home.api.runPasskeyCreate(), /response lost/);
  assert.equal(f.creates(), 1);
}
{
  const f = fixture(), home = f.reload();
  await home.show(); await home.choose(); f.setReadFailure(true);
  await assert.rejects(home.api.runPasskeyCreate(), /cannot read/);
  assert.equal(f.creates(), 0);
}
{
  const f = fixture(), home = f.reload();
  await home.show(); await home.choose(); f.response("malformed");
  await assert.rejects(home.api.runPasskeyCreate(), /invalid completion/);
  assert.equal(f.values.size, 1);
  f.response("ok"); f.setRemoveFailure(true);
  await assert.rejects(home.api.runPasskeyCreate(), /cannot clear/);
  assert.equal(f.creates(), 1);
  f.setRemoveFailure(false); await home.api.runPasskeyCreate();
  assert.equal(f.creates(), 1);
  assert.equal(f.values.size, 0);
}
{
  const f = fixture({ guest: true }), home = f.reload();
  await home.show();
  home.element("#home-unlock-secondary").emit("click");
  assert.equal(home.element("#home-enrollment-choice").hidden, false);
  home.element("#home-unlock-secondary").emit("click");
  assert.equal(home.element("#home-enrollment-choice").hidden, true);
  assert.equal(home.element("#home-unlock-primary").textContent, "Sign in");
  home.element("#home-unlock-primary").emit("click"); await tick();
  assert.equal(f.gets(), 1);
  assert.equal(f.creates(), 0);
  assert.deepEqual(home.opened(), { response: grant, flow: null });
}


// Recover selects the file before enrollment and keeps retry material in memory.
{
  const f = fixture({ purpose: "recover" }), home = f.reload();
  await home.show();
  home.element("#home-enrollment-recover").checked = true;
  home.element("#home-enrollment-recover").emit("change");
  assert.equal(home.element("#home-recovery-file").clicked, undefined);
  assert.equal(home.element("#home-unlock-primary").textContent, "Choose Recovery Kit");
  await home.api.runPasskeyCreate();
  assert.equal(home.element("#home-recovery-file").clicked, 1);
  assert.equal(f.creates(), 0, "file cancellation started a passkey");
  await home.selectKit({ schema: "wrong" });
  await home.api.runPasskeyCreate();
  assert.equal(f.creates(), 0, "malformed kit started a passkey");
  await home.selectKit({ schema: recoveryBundle.schema });
  assert.match(home.element("#home-unlock-status").textContent, /no signed Profile/);
  await home.api.runPasskeyCreate();
  assert.equal(f.creates(), 0, "kit without Profile started a passkey");
  await home.selectKit(stagedKit("bundle", false));
  assert.match(home.element("#home-unlock-status").textContent, /no signed Profile/);
  await home.api.runPasskeyCreate();
  assert.equal(f.creates(), 0, "a staged raw archive without a Profile started a passkey");
  for (const malformedProfile of ["placeholder", []]) {
    await home.selectKit({ ...recoveryBundle, people_identity: { profile_authority_bundle: malformedProfile } });
    assert.match(home.element("#home-unlock-status").textContent, /no signed Profile/);
  }
  const encrypted = { schema: "elastos.full-recovery-bundle.package/v1", ciphertext: "fixture-secret-ciphertext" };
  await home.selectKit(encrypted);
  assert.match(home.element("#home-unlock-status").textContent, /^Kit selected: my-recovery-kit\.json\. Enter its password/,
    "the cleared picker says No file chosen, so the status names the accepted kit");
  await home.api.runPasskeyCreate();
  assert.equal(f.creates(), 0, "empty password started a passkey");
  assert.match(home.element("#home-unlock-status").textContent, /Enter.*password/);
  home.element("#home-owner-token").value = "operator-secret";
  home.element("#home-recovery-password").value = "wrong-secret-password";
  f.response("ok");
  f.importResponse(request => {
    assert.equal(request.password, "wrong-secret-password");
    throw Error("invalid encrypted kit");
  });
  await assert.rejects(home.api.runPasskeyCreate(), /check its password/);
  assert.equal(f.creates(), 1);
  assert.equal(home.opened(), null);
  assert.equal(home.element("#home-recovery-password").value, "");
  assert.equal(home.element("#home-enrollment-create").disabled, true, "recovery session allowed replacement Create");
  assert.ok(f.writes.every(value => !/ciphertext|secret-password|fixture-profile-material/.test(value)));
  await home.api.runPasskeyCreate();
  assert.equal(f.creates(), 1, "retry without a kit started another passkey");
  await home.selectKit();
  f.importResponse(() => ({ schema: "elastos.full-recovery-bundle.import.response/v2",
    home_token: grant.home_token, people_identity_restore: { status: "restored", profile_did: "original-profile" },
    wallet_restore: { status: "incomplete" }, runtime_audit: { status: "incomplete", retry_token: "terminal-proof" } }));
  await assert.rejects(home.api.runPasskeyCreate(), /same kit again/);
  assert.equal(home.opened(), null);
  await home.selectKit();
  f.importResponse((request, options) => {
    assert.equal(options.headers["x-elastos-recovery-terminal"], "terminal-proof");
    return { schema: "elastos.full-recovery-bundle.import.response/v2", home_token: grant.home_token,
      people_identity_restore: { status: "restored", profile_did: "original-profile" }, wallet_restore: { status: "complete" }, runtime_audit: { status: "complete" } };
  });
  await home.api.runPasskeyCreate();
  assert.equal(f.creates(), 1, "import retry enrolled a second passkey");
  assert.ok(home.opened());
  assert.equal(f.requests.filter(r => r.path === "/api/auth/recovery/full-import").length, 3);
  assert.ok(f.requests.findIndex(r => r.path === "/api/auth/passkey/register/complete")
    < f.requests.findIndex(r => r.path === "/api/auth/recovery/full-import"));
}
{
  const f = fixture({ purpose: "recover" }), home = f.reload();
  await home.show(); await home.choose();
  f.afterCreate(() => { const error = Error("Passkey cancelled"); error.name = "NotAllowedError"; throw error; });
  await assert.rejects(home.api.runPasskeyCreate(), /Passkey check was cancelled/);
  assert.equal(home.element("#home-unlock-primary").textContent, "Choose Recovery Kit");
  assert.equal(f.requests.filter(r => r.path === "/api/auth/recovery/full-import").length, 0);
  assert.equal(home.opened(), null);
}
for (const peopleStatus of ["absent", "incomplete"]) {
  const f = fixture({ purpose: "recover" }), home = f.reload();
  await home.show(); await home.choose(); f.response("ok");
  f.importResponse(() => ({ schema: "elastos.full-recovery-bundle.import.response/v2", home_token: grant.home_token,
    people_identity_restore: { status: peopleStatus }, wallet_restore: { status: "complete" }, runtime_audit: { status: "complete" } }));
  await assert.rejects(home.api.runPasskeyCreate(), /Profile/);
  assert.equal(home.opened(), null, "missing signed Profile opened a replacement account");
}

// Owner who lost every passkey, guest registration off: the sign-in screen
// offers recovery with the terminal code and the Recovery Kit.
for (const outcome of ["accepted", "rejected", "password", "staged plain", "staged password"]) {
  const f = fixture({ purpose: "recover", ownerRecovery: true }), home = f.reload();
  await home.show();
  assert.equal(home.element("#home-unlock-secondary").hidden, true, "guest registration stays off");
  assert.equal(home.element("#home-owner-recovery-code").hidden, true);
  home.element("#home-recover-owner").emit("click");
  assert.equal(home.element("#home-unlock-title").textContent, "Recover this Home");
  assert.match(home.element("#home-unlock-copy").textContent, /elastos identity arm-owner-recovery/);
  assert.equal(home.element("#home-owner-recovery-code").hidden, false);
  assert.equal(home.element("#home-owner-recovery-code-label").hidden, false);
  assert.equal(home.element("#home-recovery-kit").hidden, false);
  assert.equal(home.element("#home-unlock-primary").textContent, "Choose Recovery Kit");
  await home.api.runOwnerRecovery();
  assert.match(home.element("#home-unlock-status").textContent, /code from the terminal/);
  assert.equal(f.creates(), 0);
  home.element("#home-owner-recovery-code").value = "terminal-code";
  const password = "legacy password ".repeat(80);
  const sealed = { schema: "elastos.full-recovery-bundle.package/v1", ciphertext: "fixture" };
  const encrypted = outcome.includes("password");
  const staged = outcome.startsWith("staged");
  const reference = stagedKit(encrypted ? "package" : "bundle", !encrypted);
  if (staged) {
    await home.selectKit(stagedKit("bundle", false));
    assert.match(home.element("#home-unlock-status").textContent, /no signed Profile/);
    await home.api.runOwnerRecovery();
    assert.equal(f.creates(), 0);
    assert(!f.requests.some(r => r.path.startsWith("/api/auth/owner-recovery/")));
  }
  const kit = staged ? reference : (encrypted ? sealed : recoveryBundle);
  await home.selectKit(kit);
  if (staged) {
    const note = home.element("#home-unlock-status").textContent;
    assert.match(note, /Local archive reference selected/);
    assert.equal(note.includes(reference.capability), false);
  }
  if (encrypted) home.element("#home-recovery-password").value = password;
  assert.equal(home.element("#home-unlock-primary").textContent, "Continue with passkey");
  if (outcome === "rejected") {
    f.response("rejected");
    await assert.rejects(home.api.runOwnerRecovery(), /Recovery Kit of this Home's owner/);
    assert.equal(f.requests.filter(r => r.path === "/api/auth/recovery/full-import").length, 0);
    assert.equal(home.opened(), null);
    continue;
  }
  await home.api.runOwnerRecovery();
  assert.equal(f.creates(), 1);
  assert.ok(f.requests.findIndex(r => r.path === "/api/auth/owner-recovery/complete")
    < f.requests.findIndex(r => r.path === "/api/auth/recovery/full-import"));
  if (staged) {
    const approval = JSON.parse(f.requests.find(r => r.path === "/api/auth/passkey-step-up/begin").options.body);
    const imported = f.requests.find(r => r.path === "/api/auth/recovery/full-import").options.body;
    assert.equal(approval.request.request_sha256, "sha256:" + createHash("sha256").update(imported).digest("hex"));
    assert(!JSON.stringify(approval).includes(reference.capability));
  }
  if (encrypted || staged) {
    for (const path of ["/api/auth/owner-recovery/complete", "/api/auth/recovery/full-import"]) {
      const body = JSON.parse(f.requests.find(r => r.path === path).options.body);
      assert.deepEqual(body[encrypted ? "package" : "bundle"], kit);
      assert.equal(body.password ?? null, encrypted ? password : null);
    }
  }
  assert.equal(home.element("#home-owner-recovery-code").value, "");
  assert.ok(home.opened());
}

// Execute the host's actual boot and unlock callback with effects recorded.
const hostSource = readFileSync(new URL("../capsules/home/browser/home-shell-host.js", import.meta.url), "utf8");
const section = (text, start, end) => {
  const a = text.indexOf(start), b = text.indexOf(end, a);
  assert.ok(a >= 0 && b > a);
  return text.slice(a, b);
};
{
  const f = fixture({ purpose: "recover" }), page = f.reload();
  await page.show(); await page.choose();
  await assert.rejects(page.api.runPasskeyCreate(), /response lost/);
  const pending = f.values.get(key);
  const calls = [];
  let unlock, currentAccount = "different-signed-in-account";
  const context = vm.createContext({
    document: { body: { dataset: {} } }, console,
    activeShellBootHintTarget: () => "", isHomeAuthError: () => false,
    async refreshHomeSession() { calls.push("refresh:" + currentAccount); return { principal_id: currentAccount }; },
    async refreshShellSummary() { return { signed_in: true }; }, homeSummarySignedIn: () => true,
    async fetchJson(path) { assert.equal(path, "/api/apps/home/runtime/ensure"); calls.push("ensure"); },
    hideHomeUnlock() { calls.push("hide"); }, startShellTimers() {},
    enterHostAuthGate() {}, currentSignedProfileDisplayName: () => "", hideHostBootMask() {},
    showHomeUnlock(callback) { unlock = callback; calls.push("unlock"); },
    profileReadinessActionTarget() { calls.push("readiness"); return "people"; },
    async activateDesktopShell() { calls.push("desktop"); },
    async openTargetFromHomeGui(target, options) { calls.push({ target, options }); },
  });
  vm.runInContext(section(hostSource, "async function boot()", "function startShellTimers()")
    + section(hostSource, "async function showHostAuthGate", "async function launchHomeTarget"), context);
  await context.boot();
  assert.equal(currentAccount, "different-signed-in-account");
  assert.deepEqual(calls, ["refresh:different-signed-in-account", "ensure", "hide"]);
  assert.equal(f.values.get(key), pending, "ordinary signed-in boot changed pending registration");
  assert.equal(f.creates(), 1);
  assert.equal(f.requests.filter(r => r.path.endsWith("/complete")).length, 1);
  await context.showHostAuthGate();
  calls.length = 0;
  await unlock(grant, { enrollmentPurpose: "recover" });
  assert.equal(calls.at(-1), "hide");
  assert.ok(!calls.includes("desktop"));
  assert.ok(!calls.includes("readiness"));
  calls.length = 0;
  const pendingProfile = { ...grant, profile_readiness: { schema: "elastos.profile.readiness/v1", status: "setup_required" } };
  context.profileReadinessActionTarget = () => { calls.push("readiness"); return "system"; };
  await unlock(pendingProfile, { enrollmentPurpose: "create" });
  assert.ok(calls.includes("readiness"));
  assert.deepEqual(JSON.parse(JSON.stringify(calls.at(-1))),
    { target: "system", options: { query: { settings: "security" } } },
    "interrupted Create must keep its setup/export path");
  calls.length = 0;
  await unlock(pendingProfile);
  assert.deepEqual(JSON.parse(JSON.stringify(calls.at(-1))),
    { target: "system", options: { query: { settings: "security", recovery: "import" } } });
}
{
  const systemSource = readFileSync(new URL("../capsules/system/browser/system.js", import.meta.url), "utf8");
  const focused = [];
  const context = vm.createContext({ requestedSettingsActionFocused: false, requestedSettingsTab: "security",
    readQueryParam: () => "import", readText: value => value,
    recoveryImportInput: { disabled: false, focus() { focused.push("import"); } },
    recoveryDownloadButton: { disabled: false, focus() { focused.push("download"); } },
    document: { querySelector: () => ({ dataset: { settings: "security" } }) },
  });
  vm.runInContext(section(systemSource, "function focusRequestedSettingsAction()", "function hasShellAccess()"), context);
  context.focusRequestedSettingsAction(); context.focusRequestedSettingsAction();
  assert.deepEqual(focused, ["import"]);
  context.requestedSettingsActionFocused = false;
  context.document.querySelector = () => ({ dataset: { settings: "about" } });
  context.focusRequestedSettingsAction();
  assert.deepEqual(focused, ["import"], "late recovery focus stole active tab focus");
}
console.log("PASS Home owner/guest Create/Recover, exact reload retry, storage, host navigation and account boundaries");

const selectedEngine = process.env.HOME_OWNER_ENROLLMENT_ENGINE;
const engines = process.argv.includes("--browser") || selectedEngine ? await importProductSmokePlaywright() : null;
if (engines) for (const engine of selectedEngine ? [selectedEngine] : ["chromium", "webkit"]) {
  assert.ok(["chromium", "webkit"].includes(engine), "supported enrollment browser engine: " + engine);
  const tabKey = engine === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";
  const { skip } = windowTestOptions(engine);
  if (skip) {
    console.log(`Home owner enrollment smoke in ${engine} # SKIP ${skip}`);
    continue;
  }
  const executablePath = process.env.ELASTOS_BROWSER_EXECUTABLE || productSmokeLaunchOptions().executablePath;
  const browser = await engines[engine].launch({
    headless: true,
    ...(engine === "chromium" && executablePath ? { executablePath } : {}),
    ...(engine === "chromium" ? { args: ["--disable-background-networking", "--disable-component-update", "--no-first-run"] } : {}),
  });
  try {
    const page = await browser.newPage({ reducedMotion: "reduce" });
    const errors = [];
    const statusRequests = [];
    let registered = false;
    page.on("pageerror", error => errors.push(error.message));
    const assets = new Map([
      ["index.html", "text/html"], ["style.css", "text/css"], ["wallet-signin.css", "text/css"], ["wallet-signin-connection.css", "text/css"], ["elastos-ui.css", "text/css"],
      ["shell-auth.js", "text/javascript"], ["shell-core.js", "text/javascript"],
      ["home-boot-hint.js", "text/javascript"], ["manifest.webmanifest", "application/manifest+json"],
      ["elastos-logo.svg", "image/svg+xml"], ["elastos-home-icon.svg", "image/svg+xml"],
      ["elastos-home-icon-192.png", "image/png"], ["assets/fonts/Inter-latin-var.woff2", "font/woff2"],
    ]);
    await page.route("**/*", async route => {
      const url = new URL(route.request().url());
      assert.equal(url.origin, "https://home-enrollment.test");
      if (url.pathname === "/apps/home-gui/wallpaper.webp") {
        return route.fulfill({ contentType: "image/webp", body: readFileSync(new URL("../capsules/home-gui/browser/wallpaper.webp", import.meta.url)) });
      }
      if (url.pathname === "/api/auth/passkey/status") {
        assert.equal(route.request().method(), "GET");
        statusRequests.push(url.pathname);
        return route.fulfill({ json: { registered, guest_registration_enabled: false } });
      }
      const name = url.pathname.slice("/apps/home/".length);
      assert(url.pathname.startsWith("/apps/home/"));
      if (name === "home-shell-host.js") {
        return route.fulfill({ contentType: "text/javascript", body: `
          import { bindHomeUnlock, showHomeUnlock } from "./shell-auth.js?v=home-update-20261003a";
          document.querySelector("#home-shell-boot-mask").hidden = true;
          bindHomeUnlock();
          await showHomeUnlock(() => { throw new Error("Unexpected enrollment dispatch"); });
        ` });
      }
      assert(assets.has(name) || /^[a-z][a-z0-9-]*\.(mjs|js)$/.test(name), "unexpected fixture request: " + url.pathname);
      return route.fulfill({ contentType: assets.get(name) || "text/javascript",
        body: readFileSync(new URL("../capsules/home/browser/" + name, import.meta.url)) });
    });
    for (const [width, height] of [[1280, 900], [390, 844], [320, 568]]) {
      await page.setViewportSize({ width, height });
      await page.goto("https://home-enrollment.test/apps/home/index.html");
      const dialog = page.getByRole("dialog", { name: "Set up Home", exact: true });
      await dialog.waitFor({ state: "visible" });
      assert.equal(await dialog.getByLabel("Recovery Kit password", { exact: true }).evaluate(input => input.maxLength), -1);
      assert.equal(await dialog.getAttribute("aria-describedby"), "home-unlock-copy");
      const create = page.getByRole("radio", { name: "Create account", exact: true });
      const recover = page.getByRole("radio", { name: "Recover account", exact: true });
      await create.focus();
      for (const purpose of ["create", "recover"]) {
        if (purpose === "recover") await create.press("ArrowDown");
        const radio = purpose === "create" ? create : recover;
        assert(await radio.isChecked(), purpose + " native radio selection");
        assert(await radio.evaluate(el => el === document.activeElement));
        assert.equal(await page.getByLabel("Your display name", { exact: true }).isVisible(), purpose === "create");
        await dialog.evaluate(el => { el.scrollTop = 0; });
        const bounds = await dialog.evaluate(el => ({
          width: innerWidth, height: innerHeight,
          boxes: [el, ...el.querySelectorAll("#home-enrollment-choice label")].map(node => {
            const { x, y, width, height } = node.getBoundingClientRect();
            return { x, y, width, height };
          }),
        }));
        for (const box of bounds.boxes) {
          assert(box.x >= 0 && box.y >= 0 && box.x + box.width <= width && box.y + box.height <= height,
            JSON.stringify({ purpose, width, height, box }));
        }
        for (const box of bounds.boxes.slice(1)) assert(box.height >= 44 && box.width >= 44);
        if (width === 390 && process.env.ELASTOS_OWNER_ENROLLMENT_SCREENSHOT_DIR) {
          const directory = resolve(process.env.ELASTOS_OWNER_ENROLLMENT_SCREENSHOT_DIR);
          mkdirSync(directory, { recursive: true });
          await page.screenshot({ path: resolve(directory, `home-enrollment-${purpose}-390.png`) });
        }
        const controls = await dialog.locator("input, button").evaluateAll(elements => elements
          .filter(el => el.getClientRects().length && !el.disabled && (el.type !== "radio" || el.checked))
          .map(el => el.id));
        assert(controls.includes("home-owner-token"), "HTTPS fixture covers the operator field");
        assert(controls.includes("home-unlock-primary"));
        await radio.focus();
        for (const [index, id] of controls.entries()) {
          if (index) await page.keyboard.press(tabKey);
          const control = page.locator("#" + id);
          assert(await control.evaluate(el => el === document.activeElement), "native Tab must reach " + id);
          await control.scrollIntoViewIfNeeded();
          const visible = await control.evaluate(el => {
            const box = el.getBoundingClientRect();
            const card = el.closest('[role="dialog"]').getBoundingClientRect();
            return box.left >= Math.max(0, card.left) && box.right <= Math.min(innerWidth, card.right)
              && box.top >= Math.max(0, card.top) && box.bottom <= Math.min(innerHeight, card.bottom);
          });
          assert(visible, id + " must be reachable inside card and viewport");
        }
      }
      await recover.press("ArrowUp");
      assert(await create.isChecked());
      assert(await page.getByLabel("Your display name", { exact: true }).isVisible());
    }
    assert.equal(statusRequests.length, 3);
    registered = true;
    for (const [width, height] of [[1280, 900], [390, 844], [320, 568]]) {
      await page.setViewportSize({ width, height });
      await page.goto("https://home-enrollment.test/apps/home/index.html");
      const recover = page.getByRole("button", { name: "Recover this Home with your Recovery Kit", exact: true });
      await recover.click();
      await page.getByRole("dialog", { name: "Recover this Home", exact: true }).waitFor();
      assert(await page.getByLabel("Code from the terminal", { exact: true }).isVisible());
      for (const [kind, hasProfile] of [["bundle", false], ["bundle", true], ["package", false]]) {
        const ref = stagedKit(kind, hasProfile);
        await page.getByLabel("Recovery Kit", { exact: true }).setInputFiles({
          name: "fixture.reference.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(ref)),
        });
        const note = page.locator("#home-unlock-status");
        if (kind === "bundle" && !hasProfile) {
          await note.filter({ hasText: "Choose a newer kit that includes your Profile." }).waitFor();
          assert(await page.getByRole("button", { name: "Choose Recovery Kit", exact: true }).isVisible());
          continue;
        }
        await note.filter({ hasText: kind === "package" ? "Enter its password" : "recover this account" }).waitFor();
        assert((await note.textContent()).includes("Local archive reference selected."));
        assert(!(await note.textContent()).includes(ref.capability));
        assert.equal(await page.getByLabel("Recovery Kit password", { exact: true }).isVisible(), kind === "package");
      }
    }
    assert.equal(statusRequests.length, 6);
    assert.deepEqual(errors, []);
    console.log("PASS " + engine + " isolated browser: six Create/Recover views, accessible dialog, native radios, 44px targets, scrollable keyboard controls, viewport bounds, zero page errors");
  } finally {
    await browser.close();
  }
}
