// Wave 2 buyer UX (#654, #665, #655): approval banner, typed runtime copy, Open link.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import test from "node:test";
import {
  marketListingLinkFromInput,
  runtimeListingStateCopy,
  viewerForListing,
} from "./listing.js";
import { finalityCopy, PENDING_FINALITY_CODE, pendingFinalityFromAnswer } from "./market-finality.js";

const PAGE = new URL("../marketplace.js", import.meta.url);
const SHELL_WINDOWS = new URL("../../../home-gui/browser/shell-windows.js", import.meta.url);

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

function extractFunction(source, name) {
  let start = source.indexOf(`function ${name}(`);
  assert.ok(start > 0, name);
  if (source.slice(start - 6, start) === "async ") start -= 6;
  const end = source.indexOf("\n}\n", start);
  assert.ok(end > start, name);
  return source.slice(start, end + 2);
}

function requestMarketListingHarness(response) {
  const source = readFileSync(PAGE, "utf8");
  const names = ["requestMarketListing", "marketListingErrorMessage"];
  const functions = names.map((name) => {
    let start = source.indexOf(`async function ${name}(`);
    if (start < 0) start = source.indexOf(`function ${name}(`);
    assert.ok(start > 0, name);
    const end = source.indexOf("\n  }\n", start);
    return source.slice(start, end + 4);
  }).join("\n");
  const unreachable = source.match(/const MARKET_UNREACHABLE_COPY = ("[^"]*");/)[1];
  return new Function(
    "fetch",
    "runtimeListingStateCopy",
    "pendingFinalityFromAnswer",
    "finalityCopy",
    "PENDING_FINALITY_CODE",
    `
    const homeToken = "fixture-home-token";
    const MARKET_UNREACHABLE_COPY = ${unreachable};
    ${functions}
    return { requestMarketListing };
  `,
  )(
    async () => ({ ok: false, json: async () => response }),
    runtimeListingStateCopy,
    pendingFinalityFromAnswer,
    finalityCopy,
    PENDING_FINALITY_CODE,
  );
}

test("typed status copy names each runtime listing state", () => {
  const readyAt = 1_800_000_000;
  const pendingAnswer = { code: "pending_finality", ready_at: readyAt };
  for (const code of [
    "finalized_unsealed",
    "no_eligible_server",
    "pool_read_unavailable",
  ]) {
    const copy = runtimeListingStateCopy(code);
    assert.match(copy, /\S/, code);
    assert.doesNotMatch(copy, /try again\.\.\.|not ready yet/i);
    assert.equal(marketListingErrorMessage()(code), copy);
  }
  const pendingCopy = runtimeListingStateCopy("pending_finality", pendingAnswer);
  assert.match(pendingCopy, /confirm this listing on chain/);
  assert.equal(runtimeListingStateCopy("pending_finality"), "");
  assert.equal(runtimeListingStateCopy("pending_finality", { code: "pending_finality" }), "");
  assert.equal(
    marketListingErrorMessage()("pending_finality"),
    "This listing could not be opened right now.",
  );
  const poolCopy = runtimeListingStateCopy("pool_read_unavailable");
  assert.match(poolCopy, /could not be opened/i);
  assert.doesNotMatch(poolCopy, /custody pool/i);
});

test("malformed pending_finality without ready_at uses generic load error, not wait copy", async () => {
  const page = requestMarketListingHarness({ code: "pending_finality" });
  await assert.rejects(
    () => page.requestMarketListing({ item: { ledger: "0x1", token_id: "0x1" } }),
    (error) => {
      assert.equal(error.code, "malformed");
      assert.equal(error.message, "This listing could not be opened right now.");
      assert.doesNotMatch(error.message, /Waiting for Base|confirm this listing/i);
      return true;
    },
  );
});

test("needs_approval Explore carries the catalog access banner and Inbox action", () => {
  const source = readFileSync(PAGE, "utf8");
  const start = source.indexOf("function marketNotice()");
  const body = source.slice(start, source.indexOf("\n  function ", start + 1));
  assert.match(body, /Allow Elacity Marketplace catalog access/);
  assert.match(body, /data-action="open-inbox"/);
  assert.match(body, /if \(state\.catalogNeedsApproval\)/);
});

test("Explore type filter applies to Your items while catalog access is pending", () => {
  const source = readFileSync(PAGE, "utf8");
  const names = [
    "renderExploreSections",
    "exploreSplitListings",
    "exploreLocalSectionMarkup",
    "exploreSourceItems",
    "sortExploreListings",
    "groupExploreListings",
    "exploreGroupFor",
    "exploreGroupId",
    "shelfNotice",
    "filteredMediaListings",
  ];
  const functions = names.map((name) => {
    let start = source.indexOf(`function ${name}(`);
    assert.ok(start > 0, name);
    if (source.slice(start - 6, start) === "async ") start -= 6;
    const end = source.indexOf("\n  }\n", start);
    return source.slice(start, end + 4);
  }).join("\n");
  const page = new Function(`
    const uint256Decimal = () => "0";
    const EXPLORE_GROUPS = [
      { id: "videos", title: "Videos", shape: "wide", limit: 8, matches: (mime) => mime.startsWith("video/") },
      { id: "documents", title: "Documents", shape: "page", limit: 8, matches: (mime) => mime.startsWith("application/pdf") },
      { id: "images", title: "Images", shape: "wide", limit: 8, matches: (mime) => mime.startsWith("image/") },
    ];
    const EXPLORE_ROW_LIMIT = 8;
    const els = { storeSections: { innerHTML: "" } };
    const state = {
      mediaTab: "explore",
      catalogNeedsApproval: true,
      catalogReady: true,
      catalogLoading: false,
      catalog: [],
      mediaListings: [
        { mintId: "aa", catalogOnly: false, mimeType: "video/mp4", displayName: "clip", accessState: "purchased" },
        { mintId: "bb", catalogOnly: false, mimeType: "application/pdf", displayName: "doc", accessState: "purchased" },
        { mintId: "cc", catalogOnly: true, mimeType: "video/mp4", displayName: "market", accessState: "available" },
      ],
      search: "",
      exploreFilter: "videos",
      exploreGroup: "",
      exploreSort: "newest",
      mediaTruncated: false,
      mediaRejected: 0,
    };
    const listingMetadata = new Map();
    const itemKey = (listing) => listing.mintId || "";
    const marketNotice = () => "";
    const renderExploreChips = () => {};
    const bindAppActions = () => {};
    const requestListingMetadata = () => {};
    const emptyState = (title) => title;
    const escapeHtml = (value) => String(value);
    const escapeAttr = escapeHtml;
    const icons = { media: "" };
    const spriteIcon = () => "";
    const formatBadge = () => "";
    const ownedLabel = () => "Purchased";
    const sellerByline = () => "Seller";
    ${functions}
    function renderMediaCard(listing) {
      return "<article>" + listing.displayName + "</article>";
    }
    return { renderExploreSections, state, els };
  `)();
  page.renderExploreSections();
  const html = page.els.storeSections.innerHTML;
  assert.match(html, /Your items/);
  assert.match(html, /clip/);
  assert.doesNotMatch(html, /<article>doc<\/article>/);
  page.state.exploreFilter = "documents";
  page.renderExploreSections();
  const filtered = page.els.storeSections.innerHTML;
  assert.match(filtered, /<article>doc<\/article>/);
  assert.doesNotMatch(filtered, /<article>clip<\/article>/);
});

test("custody launch aborts after catalog hides during pending Runtime response", async () => {
  const source = readFileSync(SHELL_WINDOWS, "utf8");
  const fn = extractFunction(source, "createBrowserTargetWindow");
  const shellState = { currentSummary: { targets: [{ target: "custody", title: "Custody" }] }, windows: new Map(), browserWindowSerial: 0 };
  let launchPromise;
  const evidence = { appended: 0, closed: 0 };
  const context = {
    shellState,
    CATALOG_GATED_TARGETS: ["custody"],
    catalogListsTarget: (summary, targetId) => Boolean(
      (summary?.targets || []).some((row) => row.target === targetId),
    ),
    requireWindowHooks: () => ({
      launchTarget: () => {
        launchPromise = new Promise((resolve) => {
          context._resolveLaunch = () => resolve({
            target: "custody",
            attach_kind: "iframe",
            launch_status: "ok",
            title: "Custody",
            route: "/apps/custody/",
          });
        });
        return launchPromise;
      },
    }),
    normalizedLaunchQuery: (query = {}) => query,
    withBrowserInstanceQuery: ({ query }) => ({ query }),
    isSingleWindowTarget: () => false,
    canonicalTargetTitle: (_id, title) => title,
    launchDidFail: () => false,
    browserWindowEntries: () => [],
    browserWindowSpec: () => ({ x: 0, y: 0, width: 100, height: 100 }),
    nextBrowserWindowId: () => "custody--1",
    createWindow: () => {
      evidence.appended += 1;
      return {
        dataset: {},
        querySelector: () => ({ classList: { add() {} }, innerHTML: "" }),
      };
    },
    armWindowControlGuard() {},
    applyWindowChrome() {},
    windowHostContainer: () => ({ appendChild() { evidence.appended += 1; } }),
    glyphTone: () => "neutral",
    WALLET_CONNECTOR_TARGETS: new Set(),
    escapeHtml: (value) => String(value),
    iframeAllowForLaunch: () => "",
    iframeSandboxForLaunch: () => "",
    getActiveStageId: () => "desktop-1",
    isDesktopSpace: () => true,
    desktopStageId: () => "desktop-1",
    syncBrowserWindow() {},
    fitLaunchedWindow() {},
    applyFullscreenStageFromPlacement() {},
    applyWindowPlacement() {},
    SYSTEM_APP_ID: "system",
    WINDOW_OPEN_CLOSE_GHOST_GUARD_MS: 0,
  };
  vm.runInNewContext(`${fn}; globalThis.run = createBrowserTargetWindow;`, context);
  const pending = context.run("custody", {});
  shellState.currentSummary = { targets: [] };
  context.closeCatalogGatedWindows = () => {
    for (const entry of [...shellState.windows.values()]) {
      if (entry.targetId === "custody") evidence.closed += 1;
    }
  };
  context.closeCatalogGatedWindows();
  assert.equal(shellState.windows.size, 0);
  context._resolveLaunch();
  await assert.rejects(pending, (error) => {
    assert.equal(error.catalogGated, true);
    return true;
  });
  assert.equal(shellState.windows.size, 0);
  assert.equal(evidence.appended, 0);
});

test("Open link accepts base.ela.city and elastos listing URLs", () => {
  const cid = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
  assert.equal(
    marketListingLinkFromInput(`https://base.ela.city/ipfs/${cid}`),
    `elastos://${cid}`,
  );
  assert.equal(marketListingLinkFromInput(`elastos://${cid}`), `elastos://${cid}`);
  assert.equal(marketListingLinkFromInput(`elastos://${cid}/`), `elastos://${cid}`);
  assert.equal(marketListingLinkFromInput(`ELASTOS://${cid.toUpperCase()}`), `elastos://${cid.toUpperCase()}`);
  assert.equal(
    marketListingLinkFromInput(`ipfs://${cid}/listing.json`),
    `elastos://${cid}`,
  );
  assert.equal(marketListingLinkFromInput(`elastos://${cid}/metadata.json`), `elastos://${cid}`);
  assert.equal(marketListingLinkFromInput("https://example.com/x"), "");
});

test("documents and media route to Reader and Player by content kind", () => {
  for (const mimeType of ["application/pdf", "image/png", "application/epub+zip"]) {
    assert.equal(viewerForListing({ contentKind: "object", mimeType }), "elacity-reader", mimeType);
  }
  assert.equal(viewerForListing({ contentKind: "media", mimeType: "video/mp4" }), "elacity-player");
});