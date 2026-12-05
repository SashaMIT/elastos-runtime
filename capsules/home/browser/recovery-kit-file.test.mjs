import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { LOCAL_RECOVERY_KIT_REFERENCE_SCHEMA, MAX_RECOVERY_KIT_FILE_BYTES, readRecoveryKitFile, recoveryKitKind } from "./recovery-kit-file.js";

test("the browser file limit matches the Runtime export limit", () => {
  const rust = readFileSync(new URL("../../../elastos/crates/elastos-server/src/api/auth_gateway.rs", import.meta.url), "utf8");
  const [, mib] = rust.match(/const MAX_RECOVERY_KIT_FILE_BYTES: usize = (\d+) \* 1024 \* 1024;/);
  assert.equal(MAX_RECOVERY_KIT_FILE_BYTES, Number(mib) * 1024 * 1024);
});

const whitespaceBlock = new Blob([" ".repeat(1024 * 1024)]);
const padding = Array(MAX_RECOVERY_KIT_FILE_BYTES / whitespaceBlock.size).fill(whitespaceBlock);

test("legacy JSON formatting preserves quoted escapes and UTF-8 across read boundaries", async () => {
  const chunkBytes = 64 * 1024;
  const first = '{"note":"a' + "\\";
  const next = String.raw`" b\\c",`;
  const name = '"name":"';
  const file = new Blob([
    "\uFEFF", " ".repeat(chunkBytes - first.length - 3), first,
    next, "\r".repeat(chunkBytes - next.length - name.length - 1), name, 'é  sí",\n\t"n":16}',
    ...padding,
  ]);
  file.text = () => { throw Error("Expected a bounded slice read"); };
  assert.deepEqual(await readRecoveryKitFile(file), { note: 'a" b\\c', name: "é  sí", n: 16 });
});

test("legacy formatting rejects invalid token gaps and misplaced byte order marks", async () => {
  for (const invalid of ['{"n":1 2}', '{"b":tr\nue}', ' \uFEFF{"n":1}']) {
    await assert.rejects(readRecoveryKitFile(new Blob([invalid, ...padding])), /Choose a valid full Recovery Kit JSON file/);
  }
});

test("a staged kit reference preserves its exact fields and private proof", async () => {
  const ref = { schema: LOCAL_RECOVERY_KIT_REFERENCE_SCHEMA, has_profile: false, kind: "package", bytes: 52_000_000,
    principal_id: "principal:fixture", localhost_root: "localhost://fixture", sha256: "a".repeat(64), capability: "c".repeat(64), filename: "a".repeat(64) + ".json" };
  const file = value => new Blob([JSON.stringify(value)]);
  assert.deepEqual(await readRecoveryKitFile(file(ref)), ref);
  assert.equal(recoveryKitKind(ref), "package");
  for (const changed of [{ kind: "other" }, { has_profile: undefined }, { has_profile: 0 }, { bytes: 0 }, { capability: undefined }, { capability: "C".repeat(64) },
    { sha256: "x".repeat(64) }, { principal_id: "" }, { localhost_root: null }, { filename: "../kit.json" }, { filename: undefined }, { extra: true }]) {
    await assert.rejects(readRecoveryKitFile(file({ ...ref, ...changed })), /Choose a valid full Recovery Kit JSON file/);
  }
});
