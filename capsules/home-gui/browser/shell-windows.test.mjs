import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

test("postCreatorNavigate checks the creator frame route before posting", () => {
  const source = readFileSync(new URL("./shell-windows.js", import.meta.url), "utf8");
  assert.match(source, /function creatorNavigateFrameReady/);
  assert.match(source, /\/apps\/creator\//);
  assert.match(source, /entry\.targetId === "creator"/);
  const postBlock = source.slice(source.indexOf("function postCreatorNavigate"), source.indexOf("const BROWSER_ONE_WINDOW_MESSAGE"));
  assert.match(postBlock, /creatorNavigateFrameReady/);
  assert.doesNotMatch(source, /errorName.*passkey-step-up/);
});