// Wave 2 buyer UX (#654, #665, #655): approval banner, typed runtime copy, Open link.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  marketListingLinkFromInput,
  runtimeListingStateCopy,
  viewerForListing,
} from "./listing.js";

const PAGE = new URL("../marketplace.js", import.meta.url);

function marketListingErrorMessage() {
  const source = readFileSync(PAGE, "utf8");
  const start = source.indexOf("function marketListingErrorMessage(code)");
  assert.ok(start > 0);
  const end = source.indexOf("\n  }\n", start);
  const unreachable = source.match(/const MARKET_UNREACHABLE_COPY = ("[^"]*");/)[1];
  return new Function(
    "runtimeListingStateCopy",
    `const MARKET_UNREACHABLE_COPY = ${unreachable};\nreturn ${source.slice(start, end + 4)}`,
  )(runtimeListingStateCopy);
}

test("typed status copy names each runtime listing state", () => {
  for (const code of [
    "pending_finality",
    "finalized_unsealed",
    "no_eligible_server",
    "pool_read_unavailable",
  ]) {
    const copy = runtimeListingStateCopy(code);
    assert.match(copy, /\S/, code);
    assert.doesNotMatch(copy, /try again\.\.\.|not ready yet/i);
    assert.equal(marketListingErrorMessage()(code), copy);
  }
});

test("needs_approval Explore carries the catalog access banner and Inbox action", () => {
  const source = readFileSync(PAGE, "utf8");
  const start = source.indexOf("function marketNotice()");
  const body = source.slice(start, source.indexOf("\n  function ", start + 1));
  assert.match(body, /Allow Elacity Marketplace catalog access/);
  assert.match(body, /data-action="open-inbox"/);
  assert.match(body, /if \(state\.catalogNeedsApproval\)/);
});

test("Explore keeps local items apart while catalog access is pending", () => {
  const source = readFileSync(PAGE, "utf8");
  assert.match(source, /function exploreSplitListings/);
  assert.match(source, /exploreLocalSectionMarkup/);
  assert.match(source, /Your items/);
  assert.match(source, /!listing\.catalogOnly/);
});

test("Open link accepts base.ela.city and elastos listing URLs", () => {
  const cid = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
  assert.equal(
    marketListingLinkFromInput(`https://base.ela.city/ipfs/${cid}`),
    `elastos://${cid}`,
  );
  assert.equal(marketListingLinkFromInput(`elastos://${cid}`), `elastos://${cid}`);
  assert.equal(
    marketListingLinkFromInput(`ipfs://${cid}/listing.json`),
    `elastos://${cid}`,
  );
  assert.equal(marketListingLinkFromInput("https://example.com/x"), "");
});

test("documents and media route to Reader and Player by content kind", () => {
  for (const mimeType of ["application/pdf", "image/png", "application/epub+zip"]) {
    assert.equal(viewerForListing({ contentKind: "object", mimeType }), "elacity-reader", mimeType);
  }
  assert.equal(viewerForListing({ contentKind: "media", mimeType: "video/mp4" }), "elacity-player");
});