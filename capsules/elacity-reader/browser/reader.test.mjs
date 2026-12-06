import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  OBJECT_CHUNK_BYTES,
  assertNoKeyMaterial,
  chunkByteLength,
  closableSession,
  parseViewerOpenData,
  parseViewerPartData,
  readLaunchContext,
} from "./reader.js";

const MINT = "a".repeat(64);
const HANDLE = "b".repeat(64);

function openData(overrides = {}) {
  return {
    schema: "elastos.library.runtime-custody-viewer/v1",
    content_kind: "object",
    mint_id: MINT,
    viewer_session_handle: HANDLE,
    expires_at: 1_756_293_600,
    content_type: "application/pdf",
    plaintext_bytes: OBJECT_CHUNK_BYTES + 10,
    chunk_count: 2,
    chunk_plaintext_bytes: OBJECT_CHUNK_BYTES,
    ...overrides,
  };
}

function partData(overrides = {}) {
  return {
    schema: "elastos.library.runtime-custody-viewer-part/v1",
    content_kind: "object",
    mint_id: MINT,
    viewer_session_handle: HANDLE,
    chunk_index: 0,
    encoding: "base64",
    data: Buffer.from("hello").toString("base64"),
    ...overrides,
  };
}

function expectation(overrides = {}) {
  return {
    mintId: MINT,
    viewerSessionHandle: HANDLE,
    chunkIndex: 0,
    chunkBytes: 5,
    ...overrides,
  };
}

function refuses(run, expected) {
  assert.throws(run, (error) => {
    assert.ok(error instanceof Error, "a plain Error must reach the reader");
    assert.match(error.message, expected);
    return true;
  });
}

test("the launch context comes from the query and the hash, never the other way round", () => {
  assert.deepEqual(
    readLaunchContext({ search: `?mint_id=${MINT}`, hash: "#home_token=tok-1" }),
    { mintId: MINT, homeToken: "tok-1" },
  );
  // A token in the query and a mint in the hash are both ignored: the token
  // must never travel anywhere a server writes down.
  assert.deepEqual(readLaunchContext({ search: "?home_token=tok-1", hash: `#mint_id=${MINT}` }), {
    mintId: "",
    homeToken: "",
  });
  assert.deepEqual(readLaunchContext({}), { mintId: "", homeToken: "" });
  assert.deepEqual(readLaunchContext(null), { mintId: "", homeToken: "" });
});

test("a reply carrying key material is refused wherever the field sits", () => {
  assert.doesNotThrow(() => assertNoKeyMaterial({ status: "ok", data: { a: [1, { b: 2 }] } }));
  for (const field of ["content_key", "cek", "iv", "share"]) {
    refuses(() => assertNoKeyMaterial({ status: "ok", data: { [field]: "x" } }), /could not open this item/i);
    refuses(() => assertNoKeyMaterial({ [field]: "x" }), /could not open this item/i);
    refuses(() => assertNoKeyMaterial({ a: { b: [{ [field]: "x" }] } }), /could not open this item/i);
    refuses(() => assertNoKeyMaterial({ data: { [field.toUpperCase()]: "x" } }), /could not open this item/i);
  }
});

test("a reply large enough to hide a field in is refused rather than half-walked", () => {
  let deep = { end: true };
  for (let level = 0; level < 20000; level += 1) deep = { next: deep };
  refuses(() => assertNoKeyMaterial(deep), /could not open this item/i);
});

test("the open reply is read only when every field it declares is present and sound", () => {
  const parsed = parseViewerOpenData(openData(), MINT);
  assert.deepEqual(parsed, {
    mintId: MINT,
    viewerSessionHandle: HANDLE,
    contentType: "application/pdf",
    plaintextBytes: OBJECT_CHUNK_BYTES + 10,
    chunkCount: 2,
    chunkBytes: OBJECT_CHUNK_BYTES,
    // C3: the rights expiry, until which a failed read stalls on this handle.
    expiresAt: openData().expires_at,
  });
});

test("a session that is not a file session is refused before anything else is read", () => {
  refuses(() => parseViewerOpenData(openData({ content_kind: "media" }), MINT), /Elacity Player/);
  // The kind check runs above the shortcuts: a media session whose other
  // fields are nonsense still gets the message that names the right viewer.
  refuses(
    () => parseViewerOpenData(openData({ content_kind: "media", content_type: "" }), MINT),
    /Elacity Player/,
  );
  refuses(() => parseViewerOpenData(openData({ content_kind: "" }), MINT), /Elacity Player/);
});

test("the open reply must carry exactly the fields a file session has", () => {
  const extra = { ...openData(), codecs: "avc1.640028" };
  refuses(() => parseViewerOpenData(extra, MINT), /could not open this item/i);
  const { chunk_plaintext_bytes: _dropped, ...missing } = openData();
  refuses(() => parseViewerOpenData(missing, MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData(null, MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData([openData()], MINT), /could not open this item/i);
});

test("a geometry that does not add up is refused rather than read around", () => {
  // The part size has to be the one this reader is built around.
  refuses(() => parseViewerOpenData(openData({ chunk_plaintext_bytes: 4096 }), MINT), /could not open this item/i);
  // The part count has to be the count that size implies for that many bytes.
  refuses(() => parseViewerOpenData(openData({ chunk_count: 1 }), MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ chunk_count: 3 }), MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ plaintext_bytes: 0, chunk_count: 0 }), MINT), /could not open this item/i);
  refuses(
    () => parseViewerOpenData(openData({ plaintext_bytes: 1.5, chunk_count: 1 }), MINT),
    /could not open this item/i,
  );
  refuses(() => parseViewerOpenData(openData({ chunk_count: "2" }), MINT), /could not open this item/i);
  refuses(
    () => parseViewerOpenData(openData({ chunk_plaintext_bytes: OBJECT_CHUNK_BYTES + 1 }), MINT),
    /could not open this item/i,
  );
});

test("Reader accepts the Creator upload range through 100 MiB before allocating file bytes", () => {
  for (const count of [65, 80, 100]) {
    const parsed = parseViewerOpenData(
      openData({ plaintext_bytes: count * OBJECT_CHUNK_BYTES, chunk_count: count }),
      MINT,
    );
    assert.equal(parsed.plaintextBytes, count * OBJECT_CHUNK_BYTES);
    assert.equal(parsed.chunkCount, count);
  }
  refuses(
    () =>
      parseViewerOpenData(
        openData({ plaintext_bytes: 100 * OBJECT_CHUNK_BYTES + 1, chunk_count: 101 }),
        MINT,
      ),
    /too large/i,
  );
  refuses(
    () =>
      parseViewerOpenData(
        openData({ plaintext_bytes: Number.MAX_SAFE_INTEGER + 1, chunk_count: 2 ** 33 }),
        MINT,
      ),
    /could not open this item/i,
  );
  // A part count that does not match the size is still refused.
  refuses(
    () => parseViewerOpenData(openData({ plaintext_bytes: 60 * OBJECT_CHUNK_BYTES, chunk_count: 59 }), MINT),
    /could not open this item/i,
  );
});

test("the open reply must be the session that was asked for", () => {
  refuses(() => parseViewerOpenData(openData(), "c".repeat(64)), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ mint_id: "nope" }), "nope"), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ viewer_session_handle: "short" }), MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ schema: "other/v1" }), MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ expires_at: 0 }), MINT), /could not open this item/i);
});

test("a content type the reader cannot even print is refused", () => {
  refuses(() => parseViewerOpenData(openData({ content_type: "" }), MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ content_type: "text/pl ain" }), MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ content_type: "text/\x00" }), MINT), /could not open this item/i);
  refuses(
    () => parseViewerOpenData(openData({ content_type: `text/${"x".repeat(300)}` }), MINT),
    /could not open this item/i,
  );
});

test("a part is checked against the part that was asked for", () => {
  assert.deepEqual(
    [...parseViewerPartData(partData(), expectation())],
    [...Buffer.from("hello")],
  );
  refuses(() => parseViewerPartData(partData({ chunk_index: 1 }), expectation()), /Part of this file/);
  refuses(
    () => parseViewerPartData(partData(), expectation({ chunkIndex: 1 })),
    /Part of this file/,
  );
  refuses(
    () => parseViewerPartData(partData({ content_kind: "media" }), expectation()),
    /Part of this file/,
  );
  refuses(
    () => parseViewerPartData(partData({ encoding: "hex" }), expectation()),
    /Part of this file/,
  );
  refuses(
    () => parseViewerPartData(partData({ mint_id: "c".repeat(64) }), expectation()),
    /Part of this file/,
  );
  // A media part reply has no content_kind and no chunk_index, so it can never
  // be read as a file part.
  const mediaPart = {
    schema: "elastos.library.runtime-custody-viewer-part/v1",
    mint_id: MINT,
    viewer_session_handle: HANDLE,
    encoding: "base64",
    data: Buffer.from("hello").toString("base64"),
  };
  refuses(() => parseViewerPartData(mediaPart, expectation()), /Part of this file/);
});

test("a part that is short, long or not base64 is refused", () => {
  refuses(() => parseViewerPartData(partData(), expectation({ chunkBytes: 4 })), /Part of this file/);
  refuses(() => parseViewerPartData(partData(), expectation({ chunkBytes: 6 })), /Part of this file/);
  refuses(() => parseViewerPartData(partData({ data: "!!!!" }), expectation()), /Part of this file/);
  refuses(() => parseViewerPartData(partData({ data: "" }), expectation()), /Part of this file/);
  // Non-canonical base64 for the same bytes is refused rather than accepted.
  refuses(() => parseViewerPartData(partData({ data: "aGVsbG9=" }), expectation()), /Part of this file/);
  const oversized = "A".repeat(Math.ceil(OBJECT_CHUNK_BYTES / 3) * 4 + 4);
  refuses(
    () => parseViewerPartData(partData({ data: oversized }), expectation({ chunkBytes: 1 })),
    /Part of this file/,
  );
});

test("the last part is exactly the remainder, and every other part is full", () => {
  const session = { plaintextBytes: OBJECT_CHUNK_BYTES + 10, chunkBytes: OBJECT_CHUNK_BYTES, chunkCount: 2 };
  assert.equal(chunkByteLength(session, 0), OBJECT_CHUNK_BYTES);
  assert.equal(chunkByteLength(session, 1), 10);
  const exact = { plaintextBytes: OBJECT_CHUNK_BYTES * 2, chunkBytes: OBJECT_CHUNK_BYTES, chunkCount: 2 };
  assert.equal(chunkByteLength(exact, 1), OBJECT_CHUNK_BYTES);
  const single = { plaintextBytes: 7, chunkBytes: OBJECT_CHUNK_BYTES, chunkCount: 1 };
  assert.equal(chunkByteLength(single, 0), 7);
});

test("a session this reader will not read is still one it can hand back", () => {
  // A reply that opens a session and then turns out to be the wrong kind has
  // already cost the runtime a session. The two fields needed to give it back
  // are read before the reply is judged, so the refusal can close it instead
  // of leaving it standing until it expires on its own.
  assert.deepEqual(closableSession(openData({ content_kind: "media" }), MINT), {
    mintId: MINT,
    viewerSessionHandle: HANDLE,
  });
  assert.deepEqual(closableSession(openData(), MINT), {
    mintId: MINT,
    viewerSessionHandle: HANDLE,
  });
  // Nothing is handed back when there is nothing sound to hand back with.
  assert.equal(closableSession(openData({ viewer_session_handle: "short" }), MINT), null);
  assert.equal(closableSession(openData({ viewer_session_handle: HANDLE.toUpperCase() }), MINT), null);
  assert.equal(closableSession(openData({ mint_id: "c".repeat(64) }), MINT), null);
  assert.equal(closableSession(openData(), "c".repeat(64)), null);
  assert.equal(closableSession(null, MINT), null);
  assert.equal(closableSession("not an object", MINT), null);
});

test("a pool open's read_ahead_segments is accepted when it is a whole number from 1 to 65535", () => {
  for (const value of [1, 6, 65535]) {
    const session = parseViewerOpenData(openData({ read_ahead_segments: value }), MINT);
    assert.equal(session.chunkCount, 2);
  }
  assert.ok(parseViewerOpenData(openData(), MINT), "the key stays optional");
});

test("a read_ahead_segments outside 1..65535 or not a whole number is refused", () => {
  for (const value of [0, -1, 65536, 1.5, "6", null, true, NaN]) {
    refuses(() => parseViewerOpenData(openData({ read_ahead_segments: value }), MINT), /could not open this item/i);
  }
});

test("an unknown extra key is still refused beside read_ahead_segments", () => {
  refuses(() => parseViewerOpenData(openData({ read_ahead_segments: 6, extra: 1 }), MINT), /could not open this item/i);
  refuses(() => parseViewerOpenData(openData({ extra: 1 }), MINT), /could not open this item/i);
});

// OPEN-LOOP F3: the Runtime's viewer contract, the one fixture its builders
// are tested against too. Every object entry must parse here.
const VIEWER_CONTRACT = JSON.parse(
  readFileSync(
    new URL(
      "../../../elastos/crates/elastos-server/src/protected_content_runtime/viewer_contract.json",
      import.meta.url,
    ),
    "utf8",
  ),
);

test("every object reply of the Runtime viewer contract parses", () => {
  const opens = VIEWER_CONTRACT.open.filter((entry) => entry.kind === "object");
  const parts = VIEWER_CONTRACT.part.filter((entry) => entry.kind === "object");
  assert.ok(opens.length >= 2 && parts.length >= 1, "the contract names object replies");
  for (const { name, reply } of opens) {
    const session = parseViewerOpenData(reply, reply.mint_id);
    assert.equal(session.viewerSessionHandle, reply.viewer_session_handle, name);
  }
  for (const { name, reply } of parts) {
    const bytes = parseViewerPartData(reply, {
      mintId: reply.mint_id,
      viewerSessionHandle: reply.viewer_session_handle,
      chunkIndex: reply.chunk_index,
      chunkBytes: Buffer.from(reply.data, "base64").length,
    });
    assert.ok(bytes.length > 0, name);
  }
});
