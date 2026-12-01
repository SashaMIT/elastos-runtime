import assert from "node:assert/strict";
import test from "node:test";

import { createLibraryRuntime } from "./api.js";

function libraryRuntimeWithFrame() {
  const posts = [];
  const listeners = new Map();
  const top = {
    postMessage(payload, origin) {
      posts.push({ payload, origin });
    },
  };
  globalThis.window = {
    location: {
      search: "?home_origin=https%3A%2F%2Fhome.test",
      origin: "https://home.test",
    },
    top,
    addEventListener(type, callback) {
      if (!listeners.has(type)) {
        listeners.set(type, []);
      }
      listeners.get(type).push(callback);
    },
    removeEventListener(type, callback) {
      const values = listeners.get(type) || [];
      listeners.set(type, values.filter((entry) => entry !== callback));
    },
    dispatchEvent(event) {
      for (const callback of listeners.get(event.type) || []) {
        callback(event);
      }
      return true;
    },
    clearTimeout() {},
    setTimeout(_fn, _ms) {
      return 0;
    },
  };
  const runtime = createLibraryRuntime({ getHomeToken: () => "home-token" });
  return { runtime, posts, window: globalThis.window };
}

test("Library openTarget refuses a Creator handoff that exceeds Home bounds", () => {
  const { runtime, posts } = libraryRuntimeWithFrame();
  const opened = runtime.openTarget("creator", {
    library_uri: "localhost://Users/test/Videos/movie.mp4",
    library_name: "n".repeat(257),
  });
  assert.equal(opened, false);
  assert.deepEqual(posts, []);
});

test("Library openTarget sends a bounded Creator handoff to Home", async () => {
  const { runtime, posts, window: frame } = libraryRuntimeWithFrame();
  const query = {
    library_uri: "localhost://Users/test/Videos/movie.mp4",
    library_revision: "rev:movie",
    library_name: "movie.mp4",
  };
  const opening = runtime.openTarget("creator", query);
  assert.equal(typeof opening?.then, "function");
  assert.equal(posts.length, 1);
  assert.equal(posts[0].payload.type, "home:open-target");
  assert.equal(posts[0].payload.target, "creator");
  assert.deepEqual(posts[0].payload.query, query);
  assert.equal(posts[0].payload.homeToken, "home-token");
  assert.match(posts[0].payload.requestId, /^[0-9a-f-]{36}$/i);
  frame.dispatchEvent({
    type: "message",
    source: frame.top,
    origin: "https://home.test",
    data: {
      type: "home:open-target-result",
      requestId: posts[0].payload.requestId,
      target: "creator",
      ok: true,
    },
  });
  assert.equal(await opening, true);
});

test("Library openTarget resolves false when Home rejects the open", async () => {
  const { runtime, posts, window: frame } = libraryRuntimeWithFrame();
  const query = {
    library_uri: "localhost://Users/test/Videos/movie.mp4",
    library_revision: "rev:movie",
    library_name: "movie.mp4",
  };
  const opening = runtime.openTarget("creator", query);
  const requestId = posts[0].payload.requestId;
  frame.dispatchEvent({
    type: "message",
    source: frame.top,
    origin: "https://home.test",
    data: {
      type: "home:open-target-result",
      requestId,
      target: "creator",
      ok: false,
      reason: "Home denied this open target.",
    },
  });
  assert.equal(await opening, false);
});