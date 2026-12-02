import assert from "node:assert/strict";
import test from "node:test";
test("passes first", () => {});
test("fails with a named cause", () => { assert.equal(1, 2, "bail fixture failure"); });
