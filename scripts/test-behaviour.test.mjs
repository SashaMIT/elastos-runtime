import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("./test-behaviour.sh", import.meta.url));

function fixture(t, ci = "") {
  const root = mkdtempSync(join(tmpdir(), "behaviour-inputs-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const inputs = join(root, "inputs");
  const log = join(root, "commands.jsonl");
  const npmLog = join(root, "npm.json");
  const sdkNpmLog = join(root, "sdk-npm.json");
  const installer = `const fs = require("node:fs"), path = require("node:path");
    fs.appendFileSync(process.env.INPUTS_LOG, JSON.stringify({
      revision: __BUILD__, args: process.argv.slice(2),
      cache: process.env.PLAYWRIGHT_BROWSERS_PATH, gc: process.env.PLAYWRIGHT_SKIP_BROWSER_GC,
      installerNode: process.env.FIXTURE_NODE_VERSION || "host",
    }) + "\\n");
    if (process.env.FAIL_REVISION === String(__BUILD__)) process.exit(73);
    fs.mkdirSync(path.join(process.env.PLAYWRIGHT_BROWSERS_PATH, "shell-" + __BUILD__), { recursive: true });
  `;
  for (const [prefix, name, version, revision] of [
    ["browser", "playwright", "1.60.0", 1223],
    ["core", "playwright-core", "1.59.1", 1217],
  ]) {
    const packageRoot = join(inputs, prefix, "node_modules", name);
    mkdirSync(packageRoot, { recursive: true });
    writeFileSync(join(packageRoot, "package.json"), JSON.stringify({ version }));
    writeFileSync(join(packageRoot, "cli.js"), installer.replaceAll("__BUILD__", String(revision)));
    if (name === "playwright") {
      const bin = join(inputs, prefix, "node_modules", ".bin");
      mkdirSync(bin);
      writeFileSync(join(bin, "playwright"), `#!/usr/bin/env node\n${installer.replaceAll("__BUILD__", String(revision))}`, { mode: 0o755 });
    }
  }
  const nodeRoot = join(inputs, "core", "node_modules", "node");
  mkdirSync(join(nodeRoot, "bin"), { recursive: true });
  writeFileSync(join(nodeRoot, "package.json"), JSON.stringify({ version: "24.21.0" }));
  const nodeLauncher = `#!/bin/sh\nexport FIXTURE_NODE_VERSION=24.21.0\nexec "${process.execPath}" "$@"\n`;
  writeFileSync(join(nodeRoot, "bin", "node"), nodeLauncher, { mode: 0o755 });
  const bin = join(root, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "npm"), `#!/usr/bin/env node
    const fs = require("node:fs"), path = require("node:path");
    const args = process.argv.slice(2);
    if (args[0] === "ci") {
      fs.writeFileSync(process.env.SDK_NPM_LOG, JSON.stringify(args));
      const sdk = path.join(args[args.indexOf("--prefix") + 1], "node_modules", "@walletconnect", "sign-client");
      fs.mkdirSync(sdk, { recursive: true });
      fs.writeFileSync(path.join(sdk, "package.json"), JSON.stringify({ version:"2.23.9" }));
      process.exit(0);
    }
    fs.writeFileSync(process.env.NPM_LOG, JSON.stringify(args));
    const nodeRoot = path.join(args[args.indexOf("--prefix") + 1], "node_modules", "node");
    fs.mkdirSync(path.join(nodeRoot, "bin"), { recursive: true });
    fs.writeFileSync(path.join(nodeRoot, "package.json"), JSON.stringify({ version: "24.21.0" }));
    fs.writeFileSync(path.join(nodeRoot, "bin", "node"), process.env.NODE_FIXTURE_BIN, { mode: 0o755 });
  `, { mode: 0o755 });
  const env = { ...process.env, CI: ci, BEHAVIOUR_INPUTS: inputs, INPUTS_LOG: log,
    NPM_LOG: npmLog, SDK_NPM_LOG: sdkNpmLog, NODE_FIXTURE_BIN: nodeLauncher, PATH: `${bin}:${process.env.PATH}`,
    PLAYWRIGHT_BROWSERS_PATH: join(root, "cache"), PLAYWRIGHT_SKIP_BROWSER_GC: "0" };
  delete env.FAIL_REVISION;
  delete env.FIXTURE_NODE_VERSION;
  return { env, log, npmLog, sdkNpmLog, nodeRoot, run: () => spawnSync("bash", [script, "inputs"], { env, encoding: "utf8", timeout: 10_000 }) };
}

for (const ci of ["", "true"]) {
  test(`behaviour inputs install both pinned browser builds${ci ? " in CI" : ""}`, t => {
    const { env, log, run } = fixture(t, ci);
    for (let attempt = 0; attempt < 2; attempt++) {
      const result = run();
      assert.equal(result.status, 0, result.stderr);
      const commands = readFileSync(log, "utf8").trim().split("\n").map(JSON.parse).slice(attempt * 2);
      assert.deepEqual(commands, [
        { revision: 1223, args: ["install", "chromium", "--only-shell", ...(ci ? ["--with-deps"] : [])], cache: env.PLAYWRIGHT_BROWSERS_PATH, gc: "1", installerNode: "host" },
        { revision: 1217, args: ["install", "chromium"], cache: env.PLAYWRIGHT_BROWSERS_PATH, gc: "1", installerNode: "24.21.0" },
      ]);
      assert.deepEqual(readdirSync(env.PLAYWRIGHT_BROWSERS_PATH).sort(), ["shell-1217", "shell-1223"]);
    }
  });
}

test("behaviour inputs fail when the older browser build cannot install", t => {
  const { env, run } = fixture(t);
  env.FAIL_REVISION = "1217";
  assert.equal(run().status, 73);
});

test("behaviour inputs install the pinned older CLI and installer runtime together", t => {
  const { env, npmLog, nodeRoot, run } = fixture(t);
  rmSync(nodeRoot, { recursive: true });
  const result = run();
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(JSON.parse(readFileSync(npmLog, "utf8")), [
    "install", "--prefix", join(env.BEHAVIOUR_INPUTS, "core"), "--no-save", "--package-lock=false",
    "playwright-core@1.59.1", "node@24.21.0",
  ]);
});

test("behaviour inputs reject a missing pinned installer binary instead of using host Node", t => {
  const { nodeRoot, run } = fixture(t);
  rmSync(join(nodeRoot, "bin", "node"));
  const result = run();
  assert.notEqual(result.status, 0, result.stderr);
  assert.match(result.stderr, /node\/bin\/node.*(?:No such file|not found)/);
});


test("behaviour inputs install the locked WalletConnect graph for a clean checkout", t => {
  const {env,sdkNpmLog,run}=fixture(t);
  const result=run();
  assert.equal(result.status,0,result.stderr);
  const prefix=join(env.BEHAVIOUR_INPUTS,"walletconnect");
  assert.deepEqual(JSON.parse(readFileSync(sdkNpmLog,"utf8")),[
    "ci","--prefix",prefix,"--ignore-scripts","--no-audit","--no-fund",
  ]);
  assert.equal(readFileSync(join(prefix,"package-lock.json"),"utf8"),readFileSync(new URL("./walletconnect/package-lock.json",import.meta.url),"utf8"));
});

test("behaviour sharding partitions the full suite with zero duplicates or omissions", () => {
  const list = args => {
    const result = spawnSync("bash", [script, "--list", ...args], { encoding: "utf8", timeout: 10_000 });
    assert.equal(result.status, 0, result.stderr);
    return result.stdout.trim().split("\n").filter(Boolean);
  };
  const full = list([]);
  assert.ok(full.length > 50, `expected full behaviour list, got ${full.length}`);
  assert.ok(full.includes("scripts/release-publish.test.mjs"), "outlier file is present");

  for (const total of [1, 2, 3, 4]) {
    const seen = [];
    for (let index = 1; index <= total; index++) {
      const part = list([`--shard=${index}/${total}`]);
      assert.ok(part.length > 0, `shard ${index}/${total} must be non-empty`);
      if (total >= 3 && index === 1) {
        assert.deepEqual(part, ["scripts/release-publish.test.mjs"]);
      }
      seen.push(...part);
    }
    assert.equal(new Set(seen).size, seen.length, `shards for N=${total} must be disjoint`);
    assert.deepEqual([...seen].sort(), [...full].sort(), `shards for N=${total} must equal full suite`);
  }
});

test("behaviour sharding rejects malformed or out-of-range shard arguments", () => {
  for (const bad of ["--shard=0/4", "--shard=5/4", "--shard=abc", "--shard=1/0", "--unknown"]) {
    const result = spawnSync("bash", [script, "--list", bad], { encoding: "utf8", timeout: 10_000 });
    assert.notEqual(result.status, 0, `expected failure for ${bad}`);
  }
});
