import assert from "node:assert/strict";
import test from "node:test";

import { createLibraryRuntime } from "./api.js";

function libraryRuntimeWithFrame() {
  const posts = [];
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
    addEventListener() {},
    removeEventListener() {},
    clearTimeout() {},
    setTimeout(fn) {
      fn();
      return 0;
    },
  };
  const runtime = createLibraryRuntime({ getHomeToken: () => "home-token" });
  return { runtime, posts };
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

test("Library openTarget sends a bounded Creator handoff to Home", () => {
  const { runtime, posts } = libraryRuntimeWithFrame();
  const query = {
    library_uri: "localhost://Users/test/Videos/movie.mp4",
    library_revision: "rev:movie",
    library_name: "movie.mp4",
  };
  assert.equal(runtime.openTarget("creator", query), true);
  assert.equal(posts.length, 1);
  assert.deepEqual(posts[0].payload, {
    type: "home:open-target",
    target: "creator",
    query,
    homeToken: "home-token",
  });
});