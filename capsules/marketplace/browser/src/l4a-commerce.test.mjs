import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { catalogCardControl } from "./market-card.js";
import { ACCESS_STATES, uint256Decimal } from "./listing.js";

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

test("an unpriced catalog card keeps verified access and opens current offers for review", () => {
  const listing = { ledger: "0x" + "ab".repeat(20), tokenId: "0x1", price: "", accessState: "price_unavailable" };
  const render = (ctx) => catalogCardControl(listing, { key: "asset", ...ctx });
  const unknown = render({ access: "checking" });
  assert.match(unknown, /data-access-key="asset"/);
  assert.match(unknown, /disabled[^>]*>Buy unavailable/);
  assert.doesNotMatch(unknown, /data-action=/);
  const held = render({ access: "held", mint: "a".repeat(64) });
  assert.match(held, /data-action="open-media"/);
  assert.doesNotMatch(held, /data-action="buy-/);
  const offers = render({ access: "available" });
  assert.match(offers, /disabled[^>]*>Buy unavailable/);
  assert.match(offers, /data-action="view-offers"[^>]*>View offers/);
  assert.doesNotMatch(offers, /data-action="buy-/);
  assert.doesNotMatch(render({ access: "available", finalityPending: true }), /View offers/);
});

test("Explore searches and sorts known prices without pricing an unavailable item at zero", () => {
  const state = { catalog: [], mediaListings: [], mediaTab: "explore" };
  const functions = [
    "catalogItemFromAnswer", "catalogMimeType", "cidOrEmpty", "exploreSourceItems",
    "filteredMediaListings", "sortExploreListings", "formatMoney", "compactUnits",
    "cardStateName", "isSoldOut", "priceBlock", "ownedLabel", "ownedHolding",
  ].map(pageFunction).join("\n");
  const api = new Function("state", "ACCESS_STATES", "uint256Decimal", "escapeHtml", "escapeAttr", `
    const payTokens = new Map();
    const NATIVE_PAY_TOKEN = "0x0000000000000000000000000000000000000000";
    ${functions}
    return { catalogItemFromAnswer, filteredMediaListings, sortExploreListings, cardStateName, priceBlock };
  `)(state, ACCESS_STATES, uint256Decimal, String, String);
  const wire = (displayName, tokenId, price, accessState, mintId = "") =>
    api.catalogItemFromAnswer({ displayName, tokenId, price, accessState, mintId,
      ledger: "0x" + "ab".repeat(20), quantity: 1 });
  const missing = wire("Unknown", "0x1", "", "price_unavailable");
  const free = wire("Free", "0x2", "0", "available");
  const paid = wire("Paid", "0x3", "72", "available");
  const owned = wire("Held", "0x4", "", "purchased", "a".repeat(64));
  state.catalog = [missing, paid, owned, free];
  const search = (text) => {
    state.search = text;
    return api.filteredMediaListings().map(item => item.displayName);
  };
  assert.deepEqual(search("price unavailable"), ["Unknown"]);
  assert.deepEqual(search("in your library"), ["Held"]);
  assert.deepEqual(search("price 0"), ["Free"]);
  assert.deepEqual(search("72 base units"), ["Paid"]);
  assert.deepEqual(search("held"), ["Held"]);
  assert.deepEqual(search("absent"), []);
  for (const invalid of [undefined, "broken", "-1", (1n << 256n).toString()]) {
    assert.equal(wire("Unknown", "0x1", invalid, "available").price, "");
  }
  assert.equal(wire("Largest", "0x1", ((1n << 256n) - 1n).toString(), "available").price,
    "0x" + "f".repeat(64));
  assert.equal(owned.price, "");
  assert.equal(api.cardStateName(owned), "owned");
  assert.match(api.priceBlock(owned, "owned"), /In your library/);
  for (const [order, known] of [["price-asc", [free, paid]], ["price-desc", [paid, free]]]) {
    state.exploreSort = order;
    assert.deepEqual(api.sortExploreListings(state.catalog), [...known, missing, owned]);
  }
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
