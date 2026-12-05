import assert from "node:assert/strict";
import test from "node:test";
import { MAX_RECOVERY_KIT_FILE_BYTES, RECOVERY_KIT_SIZE_MESSAGE } from "./recovery-kit-file.js";

// The real shell-auth module on a minimal page: lock face, card and buttons.
class FakeElement {
  constructor() {
    this.hidden = false;
    this.disabled = false;
    this.textContent = "";
    this.value = "";
    this.title = "";
    this.dataset = {};
    this.attributes = new Map();
    this.listeners = new Map();
    this.style = { setProperty() {}, removeProperty() {} };
    this.classList = { add() {}, remove() {}, toggle() {}, contains: () => false };
  }

  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }

  addEventListener(type, callback) {
    this.listeners.set(type, callback);
  }

  click() {
    this.listeners.get("click")?.({ target: this });
  }

  focus() {}
}

const elements = new Map();
const element = (selector) => {
  if (!elements.has(selector)) elements.set(selector, new FakeElement());
  return elements.get(selector);
};
globalThis.document = {
  body: { dataset: {} },
  querySelector: element,
  querySelectorAll: () => [],
  getElementById: (id) => element(`#${id}`),
};
globalThis.location = new URL("http://localhost:61180/home/");
globalThis.window = {
  PublicKeyCredential: function PublicKeyCredential() {},
  location: globalThis.location,
  sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
  matchMedia: () => ({ matches: false }),
  setTimeout,
  clearTimeout,
  setInterval: () => 1,
  clearInterval() {},
  addEventListener() {},
  dispatchEvent() { return true; },
  dispatchEvent() { return true; },
  atob,
  btoa,
};

let credentials = {};
Object.defineProperty(globalThis, "navigator", {
  configurable: true,
  value: { credentials: { get: (...args) => credentials.get(...args), create: (...args) => credentials.create(...args) } },
});

let routes = {};
const requests = [];
globalThis.fetch = async (url, init = {}) => {
  requests.push({ url, body: init.body ? JSON.parse(init.body) : null, headers: init.headers || {} });
  const route = routes[url];
  if (!route) throw new TypeError("Failed to fetch");
  const { status = 200, body = {}, retryAfter } = await route();
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: status === 403 ? "Forbidden" : "",
    headers: { get: name => name === "retry-after" ? retryAfter : null },
    text: async () => (typeof body === "string" ? body : JSON.stringify(body)),
    json: async () => body,
  };
};

const fakeCredential = () => ({
  id: "AQ",
  rawId: new Uint8Array([1]).buffer,
  type: "public-key",
  response: {
    clientDataJSON: new Uint8Array([2]).buffer,
    authenticatorData: new Uint8Array([3]).buffer,
    signature: new Uint8Array([4]).buffer,
    attestationObject: new Uint8Array([5]).buffer,
    userHandle: null,
  },
});

const savedRegistration = () => {
  const createdAt = Date.now() - 1_000;
  return {
    schema: "elastos.home.pending-registration/v1",
    created_at: createdAt,
    expires_at: createdAt + (12 * 60 * 60 * 1000),
    intent: { purpose: "create", public_name: "Saved profile" },
    ceremony_id: "saved-create",
    response: {
      id: "AQ",
      rawId: "AQ",
      type: "public-key",
      authenticatorAttachment: null,
      response: {
        transports: [],
        clientDataJson: "Ag",
        attestationObject: "BQ",
      },
    },
  };
};

const settle = async () => {
  for (let i = 0; i < 20; i += 1) await new Promise((resolve) => setImmediate(resolve));
};

const {
  addAccountPasskey,
  canRequestAppPasskeyStepUp,
  bindHomeUnlock,
  clearPendingRegistration,
  recoveryImportIncompleteMessage,
  profileReadinessActionTarget,
  showHomeUnlock,
} = await import("./shell-auth.js");

routes["/api/auth/passkey/status"] = () => ({ body: { registered: true, guest_registration_enabled: false } });
await showHomeUnlock(() => {});
bindHomeUnlock();
const faceStatus = element("#home-unlock-face-status");

async function signInOnLockFace() {
  assert.equal(element(".home-unlock-face").hidden, false, "the lock face is the sign-in surface");
  assert.equal(element(".home-unlock-card").hidden, true);
  element("#home-unlock-person").click();
  await settle();
  assert.equal(faceStatus.hidden, false, "the failure is visible on the lock face");
  assert.doesNotMatch(faceStatus.textContent.replace(/\b\d+ seconds\b/g, ""), /\d{3}|request failed|enrollment|credential|Error/i);
  return faceStatus.textContent;
}

const begin = () => ({ body: { ceremony_id: "c1", options: { publicKey: { challenge: "AA" } } } });

test("a passkey Home rejects shows one plain reason and one next step on the lock face", async () => {
  routes["/api/auth/passkey/authenticate/begin"] = begin;
  routes["/api/auth/passkey/authenticate/complete"] = () => ({ status: 403, body: "owner enrollment unavailable" });
  credentials = { get: async () => fakeCredential() };
  assert.equal(
    await signInOnLockFace(),
    "Home did not accept this passkey. Use the passkey you created for this Home.",
  );
  assert.equal(faceStatus.dataset.tone, "error");
});

test("a cancelled passkey prompt says so and how to retry", async () => {
  routes["/api/auth/passkey/authenticate/begin"] = begin;
  credentials = { get: async () => null };
  assert.equal(await signInOnLockFace(), "No passkey was used. Select your account to try again.");
  assert.equal(faceStatus.dataset.tone, "muted");
});

test("a busy or unreachable Home is named, not shown as a status code", async () => {
  routes["/api/auth/passkey/authenticate/begin"] = () => ({ status: 429, body: "Passkey sign-in is busy." });
  assert.equal(await signInOnLockFace(), "Sign-in is busy. Try again in 300 seconds.");
  delete routes["/api/auth/passkey/authenticate/begin"];
  assert.equal(
    await signInOnLockFace(),
    "Home is not responding. Check that ElastOS is running, then try again.",
  );
});

test("passkey sign-in shows the server wait rounded up to whole seconds", async () => {
  routes["/api/auth/passkey/authenticate/begin"] = () => ({status:429,retryAfter:"181",body:"Busy"});
  assert.equal(await signInOnLockFace(), "Sign-in is busy. Try again in 181 seconds.");
});

test("Creator and Marketplace request passkey approval only for connecting the default pool", () => {
  for (const actor of ["creator", "marketplace"]) {
    assert.equal(canRequestAppPasskeyStepUp(actor, "protected_content.default_pool.connect"), true);
    assert.equal(canRequestAppPasskeyStepUp(actor, "auth.passkey.add"), false);
  }
  assert.equal(canRequestAppPasskeyStepUp("library", "protected_content.default_pool.connect"), false);
  assert.equal(canRequestAppPasskeyStepUp("system", "auth.passkey.add"), true);
});

test("adding a passkey takes a fresh approval first and carries the System launch", async () => {
  requests.length = 0;
  const calls = [];
  routes["/api/auth/passkey-step-up/begin"] = () => ({
    body: {
      schema: "elastos.auth.passkey-step-up.begin.result/v1",
      ceremony_id: "step-up-1",
      options: { publicKey: { challenge: "AA" } },
    },
  });
  routes["/api/auth/passkey-step-up/complete"] = () => ({
    body: { schema: "elastos.auth.passkey-step-up.complete.result/v1", step_up_token: "fresh-approval" },
  });
  routes["/api/auth/passkey/add/begin"] = () => ({
    body: {
      schema: "elastos.auth.passkey.add.begin/v1",
      ceremony_id: "add-1",
      options: { publicKey: { challenge: "AA", user: { id: "AQ", name: "Anders · ElastOS Home (localhost:8090)", displayName: "Anders · ElastOS Home (localhost:8090)" } } },
    },
  });
  routes["/api/auth/passkey/add/complete"] = () => ({
    body: { schema: "elastos.auth.passkey.add.result/v1", proof_binding_id: "proof:passkey:new", role: "admin" },
  });
  credentials = {
    get: async () => { calls.push("approve"); return fakeCredential(); },
    create: async ({ publicKey }) => {
      assert.equal(publicKey.user.name, "Anders · ElastOS Home (localhost:8090)");
      assert.equal(publicKey.user.displayName, publicKey.user.name);
      assert.deepEqual(new Uint8Array(publicKey.user.id), new Uint8Array([1]));
      calls.push("create");
      const credential = fakeCredential();
      credential.authenticatorAttachment = "cross-platform";
      credential.response.getTransports = () => ["hybrid", "internal"];
      return credential;
    },
  };
  assert.deepEqual(await addAccountPasskey("system-launch"), { role: "admin" });
  assert.deepEqual(calls, ["approve", "create"]);
  const byUrl = Object.fromEntries(requests.map((request) => [request.url, request.body]));
  assert.equal(byUrl["/api/auth/passkey-step-up/begin"].operation, "auth.passkey.add");
  assert.equal(byUrl["/api/auth/passkey-step-up/begin"].app_token, "system-launch");
  assert.equal(byUrl["/api/auth/passkey/add/begin"].step_up_token, "fresh-approval");
  assert.equal(byUrl["/api/auth/passkey/add/begin"].app_token, "system-launch");
  assert.equal(byUrl["/api/auth/passkey/add/complete"].ceremony_id, "add-1");
  assert.equal(byUrl["/api/auth/passkey/add/complete"].response.authenticatorAttachment, "cross-platform");
  assert.deepEqual(byUrl["/api/auth/passkey/add/complete"].response.response.transports, ["hybrid", "internal"]);
  assert.equal(byUrl["/api/auth/passkey/add/complete"].app_token, "system-launch");
});

test("a refused or cancelled passkey add is one plain sentence", async () => {
  credentials = {
    get: async () => fakeCredential(),
    create: async () => null,
  };
  await assert.rejects(addAccountPasskey("system-launch"), {
    message: "No new passkey was created. Select Add passkey to try again.",
  });
  routes["/api/auth/passkey/add/begin"] = () => ({ status: 403, body: "passkey step-up token has already been used" });
  await assert.rejects(addAccountPasskey("system-launch"), {
    message: "Home did not add the passkey. Select Add passkey to try again.",
  });
});

test("recovery says it worked when only the Home's recovery record is missing", () => {
  const imported = (wallet, people, audit) => ({
    schema: "elastos.full-recovery-bundle.import.response/v2",
    wallet_restore: { status: wallet },
    people_identity_restore: { status: people },
    runtime_audit: { status: audit },
  });
  assert.equal(recoveryImportIncompleteMessage(imported("complete", "restored", "complete")), "");
  const auditOnly = recoveryImportIncompleteMessage(imported("complete", "restored", "incomplete"));
  assert.match(auditOnly, /^Your account, Profile and Wallet were recovered\./);
  assert.doesNotMatch(auditOnly, /could not finish|failed|needs completion/i);
  assert.match(auditOnly, /Choose the same kit again to finish it\.$/);
  for (const response of [
    imported("incomplete", "restored", "complete"),
    imported("complete", "incomplete", "incomplete"),
  ]) {
    assert.equal(recoveryImportIncompleteMessage(response),
      "The root was recovered. Profile or Wallet recovery still needs completion. Choose the same kit again to retry safely.");
  }
  assert.match(recoveryImportIncompleteMessage(imported("complete", "absent", "complete")),
    /has no signed Profile or name/);
});


test("first-account and guest creation preserve Runtime's passkey label and user id", async () => {
  for (const guest of [false, true]) {
    routes["/api/auth/passkey/status"] = () => ({ body: { registered: guest, guest_registration_enabled: guest } });
    const storage = new Map();
    window.sessionStorage = {
      getItem: (key) => storage.get(key) || null,
      setItem: (key, value) => storage.set(key, value),
      removeItem: (key) => storage.delete(key),
    };
    await showHomeUnlock(() => {});
    if (guest) element("#home-unlock-create").click();
    element("#home-unlock-name").value = "Anders";
    const label = "Anders · ElastOS Home (localhost:61180)";
    routes["/api/auth/passkey/register/begin"] = () => ({ body: {
      schema: "elastos.auth.passkey.register.begin/v1", ceremony_id: "named-create",
      options: { publicKey: { challenge: "AA", user: { id: "AQ", name: label, displayName: label } } },
    } });
    let created;
    credentials = { create: async ({ publicKey }) => { created = publicKey.user; return null; } };
    element("#home-unlock-primary").click();
    await settle();
    assert.equal(created?.name, label, `guest=${guest}`);
    assert.equal(created.displayName, label);
    assert.deepEqual(new Uint8Array(created.id), new Uint8Array([1]));
  }
});

test("a saved attempt without a credential can restart public owner setup", async () => {
  const key = "elastos.home.pending-registration/v1";
  const pending = { ...savedRegistration(), ceremony_id: null, response: null };
  const storage = new Map([[key, JSON.stringify(pending)]]);
  window.sessionStorage = {
    getItem: (name) => storage.get(name) ?? null,
    setItem: (name, value) => storage.set(name, value),
    removeItem: (name) => storage.delete(name),
  };
  const previousLocation = globalThis.location;
  const publicLocation = new URL("https://home.example/home/");
  globalThis.location = publicLocation;
  window.location = publicLocation;
  try {
    routes["/api/auth/passkey/status"] = () => ({ body: { registered: false, guest_registration_enabled: false } });
    await showHomeUnlock(() => {});

    assert.equal(element("#home-unlock-title").textContent, "Set up Home");
    assert.equal(element("#home-unlock-primary").textContent, "Create admin passkey");
    assert.equal(element("#home-owner-token").hidden, false);
    element("#home-owner-token").value = "fresh-owner-claim";
    routes["/api/auth/passkey/register/begin"] = () => ({ body: {
      schema: "elastos.auth.passkey.register.begin/v1",
      ceremony_id: "fresh-owner",
      options: { publicKey: { challenge: "AA", user: { id: "AQ", name: "Saved profile", displayName: "Saved profile" } } },
    } });
    credentials = { create: async () => null };
    requests.length = 0;
    element("#home-unlock-primary").click();
    await settle();

    const begin = requests.find(({ url }) => url === "/api/auth/passkey/register/begin");
    assert.equal(begin.headers["x-elastos-owner-enrollment"], "fresh-owner-claim");
    assert.deepEqual(begin.body, { intent: { purpose: "create", public_name: "Saved profile" } });
    assert.equal(requests.some(({ url }) => url === "/api/auth/passkey/register/complete"), false);
  } finally {
    globalThis.location = previousLocation;
    window.location = previousLocation;
  }
});

test("a saved recovery intent without a credential can resume or return to sign in", async () => {
  const key = "elastos.home.pending-registration/v1";
  const pending = {
    ...savedRegistration(),
    intent: { purpose: "recover" },
    ceremony_id: null,
    response: null,
  };
  const storage = new Map([[key, JSON.stringify(pending)]]);
  window.sessionStorage = {
    getItem: (name) => storage.get(name) ?? null,
    setItem: (name, value) => storage.set(name, value),
    removeItem: (name) => storage.delete(name),
  };
  routes["/api/auth/passkey/status"] = () => ({ body: { registered: true, guest_registration_enabled: true } });
  await showHomeUnlock(() => {});

  assert.equal(element("#home-unlock-title").textContent, "Resume setup");
  assert.equal(element("#home-unlock-primary").textContent, "Choose Recovery Kit");
  assert.equal(element("#home-unlock-secondary").textContent, "Back to sign in");
  assert.equal(element("#home-unlock-secondary").hidden, false);
  assert.equal(storage.has(key), true);

  element("#home-unlock-secondary").click();
  assert.equal(storage.has(key), false);
  assert.equal(element("#home-unlock-title").textContent, "Sign in");
});

test("a saved create intent without a credential restarts as a guest", async () => {
  const key = "elastos.home.pending-registration/v1";
  const pending = { ...savedRegistration(), ceremony_id: null, response: null };
  const storage = new Map([[key, JSON.stringify(pending)]]);
  window.sessionStorage = {
    getItem: (name) => storage.get(name) ?? null,
    setItem: (name, value) => storage.set(name, value),
    removeItem: (name) => storage.delete(name),
  };
  routes["/api/auth/passkey/status"] = () => ({ body: { registered: true, guest_registration_enabled: true } });
  await showHomeUnlock(() => {});

  assert.equal(element("#home-unlock-title").textContent, "Resume setup");
  assert.equal(element("#home-unlock-primary").textContent, "Create guest passkey");
  routes["/api/auth/passkey/register/begin"] = () => ({ body: {
    schema: "elastos.auth.passkey.register.begin/v1",
    ceremony_id: "fresh-guest",
    options: { publicKey: { challenge: "AA", user: { id: "AQ", name: "Saved profile", displayName: "Saved profile" } } },
  } });
  credentials = { create: async () => null };
  requests.length = 0;
  element("#home-unlock-primary").click();
  await settle();

  assert.deepEqual(requests.find(({ url }) => url === "/api/auth/passkey/register/begin")?.body,
    { intent: { purpose: "create", public_name: "Saved profile" } });
  assert.equal(requests.some(({ url }) => url === "/api/auth/passkey/register/complete"), false);
});

test("leaving a saved setup starts a new guest ceremony", async () => {
  const key = "elastos.home.pending-registration/v1";
  const storage = new Map([[key, JSON.stringify(savedRegistration())]]);
  window.sessionStorage = {
    getItem: (name) => storage.get(name) ?? null,
    setItem: (name, value) => storage.set(name, value),
    removeItem: (name) => storage.delete(name),
  };
  routes["/api/auth/passkey/status"] = () => ({ body: { registered: true, guest_registration_enabled: true } });
  await showHomeUnlock(() => {});
  assert.equal(element("#home-unlock-title").textContent, "Resume setup");

  element("#home-unlock-secondary").click();
  assert.equal(element("#home-unlock-title").textContent, "Sign in");
  assert.equal(storage.has(key), false);
  element("#home-unlock-create").click();
  assert.equal(element("#home-unlock-title").textContent, "Create guest account");
  assert.equal(element("#home-unlock-primary").textContent, "Create guest passkey");
  assert.doesNotMatch(element("#home-unlock-copy").textContent, /Saved profile|Resume setup/);
  element("#home-unlock-name").value = "New guest";

  const label = "New guest · ElastOS Home (localhost:61180)";
  routes["/api/auth/passkey/register/begin"] = () => ({ body: {
    schema: "elastos.auth.passkey.register.begin/v1",
    ceremony_id: "new-guest",
    options: { publicKey: { challenge: "AA", user: { id: "AQ", name: label, displayName: label } } },
  } });
  delete routes["/api/auth/passkey/register/complete"];
  let created = false;
  credentials = { create: async () => { created = true; return null; } };
  requests.length = 0;
  element("#home-unlock-primary").click();
  await settle();

  assert.equal(created, true);
  assert.deepEqual(
    requests.filter(({ url }) => url === "/api/auth/passkey/register/begin").map(({ body }) => body),
    [{ intent: { purpose: "create", public_name: "New guest" } }],
  );
  assert.equal(requests.some(({ url }) => url === "/api/auth/passkey/register/complete"), false);
});

test("a damaged saved setup offers Dismiss as its only action", async () => {
  const key = "elastos.home.pending-registration/v1";
  const storage = new Map([[key, "{"]]);
  window.sessionStorage = {
    getItem: (name) => storage.get(name) ?? null,
    setItem: (name, value) => storage.set(name, value),
    removeItem: (name) => storage.delete(name),
  };
  routes["/api/auth/passkey/status"] = () => ({ body: { registered: true, guest_registration_enabled: true } });
  await showHomeUnlock(() => {});

  assert.equal(element("#home-unlock-primary").textContent, "Dismiss");
  assert.equal(element("#home-unlock-secondary").hidden, true);
  assert.equal(element("#home-enrollment-dismiss").hidden, true);

  requests.length = 0;
  element("#home-unlock-primary").click();
  await settle();
  assert.equal(storage.has(key), false);
  assert.equal(element("#home-unlock-title").textContent, "Sign in");
  assert.equal(element("#home-unlock-primary").textContent, "Sign in");
  assert.equal(requests.some(({ url }) => url.includes("/register/")), false);
});

test("Recover account explains an oversized kit and accepts a password kit on the next selection", async () => {
  routes["/api/auth/passkey/status"] = () => ({ body: { registered: true } });
  window.sessionStorage = { getItem: () => null, setItem() {}, removeItem() {} };
  await showHomeUnlock(() => {});
  element("#home-recover-owner").click();
  const picker = element("#home-recovery-file");
  const password = element("#home-recovery-password");
  const status = element("#home-unlock-status");
  requests.length = 0;
  const block = new Blob(["a".repeat(1024 * 1024)]);
  const content = Array(MAX_RECOVERY_KIT_FILE_BYTES / block.size).fill(block);
  picker.files = [new Blob(['{"value":"', ...content, '"}'])];
  await picker.listeners.get("change")();
  assert.equal(status.textContent, RECOVERY_KIT_SIZE_MESSAGE);
  assert.equal(status.dataset.tone, "error");
  assert.equal(password.hidden, true);

  const kit = { schema: "elastos.full-recovery-bundle.package/v1" };
  picker.files = [{ name: "fixture.json", size: MAX_RECOVERY_KIT_FILE_BYTES, text: async () => JSON.stringify(kit) }];
  await picker.listeners.get("change")();
  assert.match(status.textContent, /Kit selected: fixture.json.*Enter its password/);
  assert.equal(password.hidden, false);
  assert.equal(requests.length, 0);
  picker.files = [];
  await picker.listeners.get("change")();
});

test("owner recovery preserves Runtime's passkey label and user id", async () => {
  routes["/api/auth/passkey/status"] = () => ({ body: { registered: true, guest_registration_enabled: false } });
  window.sessionStorage = { getItem: () => null, setItem() {}, removeItem() {} };
  await showHomeUnlock(() => {});
  element("#home-recover-owner").click();
  element("#home-owner-recovery-code").value = "fixture-code";
  const kit = JSON.stringify({ schema: "elastos.full-recovery-bundle/v1", people_identity: { profile_authority_bundle: {} } });
  element("#home-recovery-file").files = [{ size: kit.length, text: async () => kit }];
  await element("#home-recovery-file").listeners.get("change")();
  const label = "Account recovery · ElastOS Home (localhost:61180)";
  routes["/api/auth/owner-recovery/begin"] = () => ({ body: {
    schema: "elastos.auth.passkey.register.begin/v1", ceremony_id: "named-recovery",
    options: { publicKey: { challenge: "AA", user: { id: "AQ", name: label, displayName: label } } },
  } });
  let created;
  credentials = { create: async ({ publicKey }) => { created = publicKey.user; return null; } };
  element("#home-unlock-primary").click();
  await settle();
  assert.equal(created?.name, label);
  assert.equal(created.displayName, label);
  assert.deepEqual(new Uint8Array(created.id), new Uint8Array([1]));
});

test("recovery import binds a fresh passkey approval to the exact request", async () => {
  routes["/api/auth/passkey/status"] = () => ({ body: { registered: true, guest_registration_enabled: false } });
  window.sessionStorage = { getItem: () => null, setItem() {}, removeItem() {} };
  await showHomeUnlock(() => {});
  element("#home-recover-owner").click();
  element("#home-owner-recovery-code").value = "fixture-code";
  const kit = { schema: "elastos.full-recovery-bundle/v1", people_identity: { profile_authority_bundle: {} } };
  // Formatting beyond the old picker limit must leave the approved import bytes unchanged.
  element("#home-recovery-file").files = [new Blob([" ".repeat(1024 * 1024), JSON.stringify(kit, null, 2)])];
  await element("#home-recovery-file").listeners.get("change")();

  routes["/api/auth/owner-recovery/begin"] = () => ({ body: {
    schema: "elastos.auth.passkey.register.begin/v1",
    ceremony_id: "owner-recovery",
    options: { publicKey: { challenge: "AA", user: { id: "AQ", name: "Recovered", displayName: "Recovered" } } },
  } });
  routes["/api/auth/owner-recovery/complete"] = () => ({ body: {
    schema: "elastos.auth.passkey.verify/v2",
    principal_id: "principal:recovered",
    session_id: "session:recovered",
    home_token: "home:recovered",
  } });
  routes["/api/auth/recovery/status"] = () => ({ body: {
    principal_id: "principal:recovered",
    localhost_root: "root:localhost",
  } });
  routes["/api/auth/passkey-step-up/begin"] = () => ({ body: {
    schema: "elastos.auth.passkey-step-up.begin.result/v1",
    ceremony_id: "approve-import",
    options: { publicKey: { challenge: "AA" } },
  } });
  routes["/api/auth/passkey-step-up/complete"] = () => ({ body: {
    schema: "elastos.auth.passkey-step-up.complete.result/v1",
    step_up_token: "approved-import",
  } });
  routes["/api/auth/recovery/full-import"] = () => ({ body: {
    schema: "elastos.full-recovery-bundle.import.response/v2",
    wallet_restore: { status: "complete" },
    people_identity_restore: { status: "restored" },
    runtime_audit: { status: "incomplete" },
  } });
  credentials = { create: async () => fakeCredential(), get: async () => fakeCredential() };
  requests.length = 0;
  element("#home-unlock-primary").click();
  await settle();

  const approval = requests.find(({ url }) => url === "/api/auth/passkey-step-up/begin")?.body;
  assert.deepEqual(approval, {
    schema: "elastos.auth.passkey-step-up.begin.request/v1",
    app_token: "home:recovered",
    operation: "auth.full-recovery-bundle.import",
    request: {
      schema: "elastos.full-recovery-bundle.import.step-up-intent/v1",
      request_sha256: "sha256:b19071e55abd4ddabf052c4f525b197513d8de42c370d143cadf5e4d3fca4c29",
    },
  });
  const imported = requests.find(({ url }) => url === "/api/auth/recovery/full-import")?.body;
  const importRequest = requests.find(({ url }) => url === "/api/auth/recovery/full-import");
  assert.equal(importRequest.headers["x-elastos-step-up-token"], "approved-import");
  assert.equal(imported.step_up_token, undefined);
  assert.deepEqual(imported, {
    schema: "elastos.full-recovery-bundle.import.request/v1",
    principal_id: "principal:recovered",
    localhost_root: "root:localhost",
    bundle: kit,
    package: null,
    password: null,
    reassign_to_current_principal: true,
    did_recovery_proof: null,
    require_profile: true,
  });
});
test("wallet sign-in opens the account when the contract result has no enrollment metadata", () => {
  const response = {app_token:"home", session_id:"session", principal_id:"principal:alex", proof_binding_id:"wallet:one"};
  assert.equal(profileReadinessActionTarget(response, {walletSignin:true}), "");
  assert.equal(profileReadinessActionTarget({}), "system", "passkey enrollment keeps its Profile check");
  assert.equal(profileReadinessActionTarget({...response, profile_readiness:{schema:"elastos.profile.readiness/v1",status:"setup_required"}}, {walletSignin:true}), "system", "explicit Runtime readiness still owns setup");
  assert.equal(profileReadinessActionTarget({...response, profile_readiness:{schema:"elastos.profile.readiness/v1",status:"ready"}}, {walletSignin:true}), "");
});

test("Home has one Sign in entry and offers choices in its sign-in sheet", async () => {
  const {readFile} = await import("node:fs/promises");
  const markup = await readFile(new URL("./index.html", import.meta.url), "utf8");
  assert.doesNotMatch(markup, /Other options|data-home-signin-options/);
  routes["/api/auth/passkey/status"] = () => ({body:{registered:true,wallet_signin_available:true,wallet_signin_connectors:["wallet-metamask"]}});
  await showHomeUnlock(() => {});
  assert.equal(element("#home-unlock-person").disabled, false);
  routes["/api/auth/passkey/status"] = () => ({body:{registered:true}});
});

test("plainUnlockErrorMessage replaces raw WebAuthn spec URLs on cancel", async () => {
  const { plainUnlockErrorMessage } = await import("./shell-auth.js?v=home-wallpaper-20261030b");
  const scrubbed = plainUnlockErrorMessage(
    Object.assign(new Error("The operation either timed out or was not allowed. https://www.w3.org/TR/webauthn-2/#sctn-createCredential"), { name: "NotAllowedError" }),
  );
  assert.equal(scrubbed.message, "Passkey check was cancelled. Try again when ready.");
  assert.equal(scrubbed.tone, "muted");
});

test("showHomeUnlock lets returning sign-in proceed cleanly when sessionStorage read is blocked", async () => {
  const { showHomeUnlock } = await import("./shell-auth.js?v=home-wallpaper-20261030b");
  window.sessionStorage = {
    getItem() { throw new Error("blocked"); },
    setItem() { throw new Error("blocked"); },
    removeItem() { throw new Error("blocked"); },
  };
  routes["/api/auth/passkey/status"] = () => ({ body: { registered: true } });
  await assert.doesNotReject(() => showHomeUnlock(() => {}));
  assert.equal(element("#home-unlock-status").textContent, "");
});

test("opening Home keeps wallet identities out of browser storage", async () => {
 const values=new Map();
 globalThis.localStorage={getItem:k=>values.get(k),setItem:(k,v)=>values.set(k,v),removeItem:k=>values.delete(k)};
 try {
  routes['/api/auth/passkey/status']=()=>({body:{registered:true}});
  await showHomeUnlock(()=>{});assert.deepEqual([...values.keys()],[]);
 } finally {delete globalThis.localStorage;}
});

test("registration completion uses fail-closed clearPendingRegistration", async () => {
  const key = "elastos.home.pending-registration/v1";
  const pending = savedRegistration();
  const storage = new Map([[key, JSON.stringify(pending)]]);
  let removeThrows = false;
  window.sessionStorage = {
    getItem: (name) => storage.get(name) ?? null,
    setItem: (name, value) => storage.set(name, value),
    removeItem: (name) => {
      if (removeThrows) throw new Error("blocked");
      storage.delete(name);
    },
  };
  routes["/api/auth/passkey/status"] = () => ({ body: { registered: true, guest_registration_enabled: false } });
  await showHomeUnlock(() => {});
  assert.equal(element("#home-unlock-title").textContent, "Resume setup");
  removeThrows = true;
  assert.equal(clearPendingRegistration(), false);
  assert.match(element("#home-unlock-status").textContent, /cannot clear/);
  assert.equal(storage.has(key), true);
  removeThrows = false;
  assert.equal(clearPendingRegistration(), true);
  assert.equal(storage.has(key), false);
  const source = await import("node:fs").then((fs) =>
    fs.readFileSync(new URL("./shell-auth.js", import.meta.url), "utf8"),
  );
  assert.match(source, /if \(!clearPendingRegistration\(\)\) \{\s*\n\s*throw new Error\("Home cannot clear setup retry data\. Check browser storage and retry\."\);/);
});

test("Change name / Start over on an unregistered Home returns to first-time setup", async () => {
  const source = await import("node:fs").then((fs) =>
    fs.readFileSync(new URL("./shell-auth.js", import.meta.url), "utf8"),
  );
  const dismiss = source.slice(
    source.indexOf("function dismissPendingSetup"),
    source.indexOf("function renderEnrollmentChoice"),
  );
  assert.match(dismiss, /showHomeUnlock\(unlockCallback\)/);
  assert.doesNotMatch(dismiss, /renderUnlockMode\(\{ registered: true/);

  const key = "elastos.home.pending-registration/v1";
  const pending = { ...savedRegistration(), ceremony_id: null, response: null };
  const storage = new Map([[key, JSON.stringify(pending)]]);
  window.sessionStorage = {
    getItem: (name) => storage.get(name) ?? null,
    setItem: (name, value) => storage.set(name, value),
    removeItem: (name) => storage.delete(name),
  };
  routes["/api/auth/passkey/status"] = () => ({ body: { registered: true, guest_registration_enabled: true } });
  await showHomeUnlock(() => {});
  clearPendingRegistration();
  routes["/api/auth/passkey/status"] = () => ({ body: { registered: false, guest_registration_enabled: false } });
  await showHomeUnlock(() => {});
  assert.equal(element("#home-unlock-title").textContent, "Set up Home");
  assert.equal(element("#home-unlock-primary").textContent, "Create admin passkey");
  assert.equal(element("#home-unlock-name").hidden, false);
});
