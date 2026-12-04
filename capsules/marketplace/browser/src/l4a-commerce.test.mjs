import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { catalogCardControl } from "./market-card.js";

const page = readFileSync(new URL("../marketplace.js", import.meta.url), "utf8");

function pageFunction(name) {
  const start = page.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `${name} is present`);
  let depth = 0;
  for (let index = page.indexOf("{", start); index < page.length; index += 1) {
    if (page[index] === "{") depth += 1;
    if (page[index] === "}" && --depth === 0) return page.slice(start, index + 1);
  }
  throw new Error(`unbalanced ${name}`);
}

test("unknown market prices render as unavailable and cannot be bought", () => {
  const source = `${pageFunction("cardStateName")}\n${pageFunction("priceBlock")}`;
  const run = new Function("formatMoney", "escapeHtml", "escapeAttr", "isSoldOut", `${source}; return { cardStateName, priceBlock };`)(
    () => ({ value: "0", unit: "", title: "0" }),
    String,
    String,
    () => false,
  );
  const listing = { price: "", accessState: "price_unavailable" };
  assert.equal(run.cardStateName(listing), "unavailable");
  assert.match(run.priceBlock(listing, "unavailable"), /Price unavailable/);
  const control = catalogCardControl(
    { ledger: "eip155:8453", tokenId: "0x1", price: "", accessState: "price_unavailable" },
    { key: "k", access: "available" },
  );
  assert.match(control, /disabled/);
  assert.match(control, /Price unavailable/);
  assert.doesNotMatch(control, /data-action="buy-/);
});

test("Wallet opens from Marketplace with the Home token", () => {
  const posted = [];
  const open = new Function("window", "homeParentOrigin", "homeToken", "showToast", `${pageFunction("openWalletForApproval")}; return openWalletForApproval;`)(
    { top: { postMessage: (message, origin) => posted.push({ message, origin }) } },
    "https://home.test",
    "launch-token",
    assert.fail,
  );
  open();
  assert.deepEqual(posted, [{
    message: { type: "home:open-target", target: "wallet", homeToken: "launch-token" },
    origin: "https://home.test",
  }]);
});

test("Marketplace has a passkey-bound default pool connect request", () => {
  assert.match(page, /protected_content\.default_pool\.connect/);
  assert.match(page, /\/api\/protected-content\/default-pool\/connect/);
  assert.match(page, /requestHomePasskeyStepUp/);
});

test("Marketplace describes local apps and protected content without install claims", () => {
  const capsule = JSON.parse(readFileSync(new URL("../../capsule.json", import.meta.url), "utf8"));
  assert.match(capsule.description, /apps on this Home/i);
  assert.match(capsule.description, /protected content/i);
  assert.equal(capsule.interfaces[0].methods.some((method) => method.id === "capsule.install"), false);
});
