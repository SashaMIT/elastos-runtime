import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const PAGE = new URL("../marketplace.js", import.meta.url);

test("buy confirmation names the pay token and seller correctly", () => {
  const source = readFileSync(PAGE, "utf8");
  const block = source.slice(
    source.indexOf("function showBuyConfirmation(mintId)"),
    source.indexOf("bindAppActions(els.detailContent);", source.indexOf("function showBuyConfirmation(mintId)")),
  );
  assert.match(block, /money\.title/, "price line must use the full token identity from formatMoney");
  assert.match(block, /Pay token \$\{escapeHtml\(payTokenLine\)\}/);
  assert.match(block, /Seller \$\{escapeHtml\(abbreviateAddress\(sellerAddr\)\)\}/);
  assert.doesNotMatch(
    block,
    /Operative \$\{escapeHtml\(abbreviateAddress\(listing\.sellerAddress\)\)\}/,
    "sellerAddress must not be labeled Operative",
  );
});