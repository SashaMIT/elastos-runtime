import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

const script = new URL("./cargo-audit-diff.mjs", import.meta.url);
const workflow = new URL("../.github/workflows/ci.yml", import.meta.url);
const emptyPolicy = "[advisories]\nignore = []\n";

function git(repo, ...args) {
  const result = spawnSync("git", ["-C", repo, ...args], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  return result.stdout.trim();
}

function writeFiles(repo, files) {
  for (const [path, contents] of Object.entries(files)) {
    const target = join(repo, path);
    if (contents === null) {
      rmSync(target, { force: true });
      continue;
    }
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, contents);
  }
}

function makeRepo(t, baseFiles, headFiles) {
  const repo = mkdtempSync(join(tmpdir(), "cargo-audit-diff-repo-"));
  t.after(() => rmSync(repo, { recursive: true, force: true }));
  git(repo, "init", "-q");
  git(repo, "config", "user.email", "audit-test@example.invalid");
  git(repo, "config", "user.name", "Audit Test");
  writeFiles(repo, {
    "elastos/.cargo/audit.toml": emptyPolicy,
    ...baseFiles,
  });
  git(repo, "add", "-A");
  git(repo, "commit", "-qm", "base");
  const base = git(repo, "rev-parse", "HEAD");
  writeFiles(repo, { "head-marker": "head\n", ...headFiles });
  git(repo, "add", "-A");
  git(repo, "commit", "-qm", "head");
  return { repo, base, head: git(repo, "rev-parse", "HEAD") };
}

function lock(...advisories) {
  return `${JSON.stringify({ advisories })}\n`;
}

function advisory(id, name, version) {
  return { id, name, version };
}

function makeFakeAudit(t) {
  const root = mkdtempSync(join(tmpdir(), "cargo-audit-diff-bin-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const executable = join(root, "cargo-audit");
  writeFileSync(executable, `#!/usr/bin/env node
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

const args = process.argv.slice(2);
const value = flag => args[args.indexOf(flag) + 1];
if (args[0] !== "audit" || !args.includes("--json") ||
    !args.includes("--no-yanked") ||
    !value("--db") || !value("--file")) {
  process.stderr.write("unexpected cargo-audit arguments\\n");
  process.exit(2);
}
const policyPath = join(process.cwd(), ".cargo", "audit.toml");
const policy = existsSync(policyPath) ? readFileSync(policyPath, "utf8") : "";
if (process.env.AUDIT_LOG) {
  appendFileSync(process.env.AUDIT_LOG, JSON.stringify({ cwd: process.cwd(), args, policy }) + "\\n");
}
const source = readFileSync(value("--file"), "utf8");
if (source.includes("DB_ERROR")) {
  process.stderr.write("database unavailable\\n");
  process.exit(2);
}
if (source.includes("MISSING_JSON")) process.exit(1);
if (source.includes("MALFORMED_JSON")) {
  process.stdout.write("{broken");
  process.exit(1);
}
if (source.includes("INVALID_SCHEMA")) {
  process.stdout.write(JSON.stringify({ vulnerabilities: { found: false, count: 0 } }));
  process.exit(0);
}
if (source.includes("UNEXPECTED_EXIT_ONE")) {
  process.stdout.write(JSON.stringify({
    vulnerabilities: { found: false, count: 0, list: [] },
  }));
  process.exit(1);
}
if (source.includes("UNEXPECTED_EXIT_ZERO")) {
  process.stdout.write(JSON.stringify({
    vulnerabilities: {
      found: true,
      count: 1,
      list: [{
        advisory: { id: "RUSTSEC-2026-9999" },
        package: { name: "unexpected" , version: "1.0.0" },
      }],
    },
  }));
  process.exit(0);
}
const ignored = new Set([...policy.matchAll(/RUSTSEC-\\d{4}-\\d{4}/g)].map(match => match[0]));
const advisories = JSON.parse(source).advisories.filter(item => !ignored.has(item.id));
const list = advisories.map(({ id, name, version }) => ({
  advisory: { id },
  package: { name, version },
  versions: { patched: [] },
}));
process.stdout.write(JSON.stringify({
  database: {}, lockfile: {}, settings: {}, warnings: {},
  vulnerabilities: { found: list.length > 0, count: list.length, list },
}));
process.exit(list.length > 0 ? 1 : 0);
`);
  chmodSync(executable, 0o755);
  return executable;
}

function runDiff(t, baseFiles, headFiles) {
  const { repo, base, head } = makeRepo(t, baseFiles, headFiles);
  const cargoAudit = makeFakeAudit(t);
  const db = join(repo, "advisory-db");
  const log = join(repo, "audit.log");
  mkdirSync(db);
  const result = spawnSync(process.execPath, [script.pathname,
    "--repo", repo,
    "--base", base,
    "--head", head,
    "--db", db,
    "--fetch",
    "--cargo-audit", cargoAudit,
  ], { encoding: "utf8", env: { ...process.env, AUDIT_LOG: log } });
  return {
    ...result,
    calls: existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").filter(Boolean).map(JSON.parse) : [],
  };
}

function assertOneFetch(calls) {
  assert(calls.length > 1, "expected a bootstrap audit and comparison audits");
  assert.equal(calls.filter(call => !call.args.includes("--no-fetch")).length, 1);
  assert(!calls[0].args.includes("--no-fetch"), "the first audit must fetch the database");
  assert(calls.slice(1).every(call => call.args.includes("--no-fetch")),
    "every comparison audit must use the fetched snapshot");
}

test("a pre-existing advisory in the same lockfile passes", (t) => {
  const known = advisory("RUSTSEC-2026-0001", "known-bad", "1.0.0");
  const result = runDiff(t, { "elastos/Cargo.lock": lock(known) }, { "elastos/Cargo.lock": lock(known) });
  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.equal(result.calls.length, 3);
  assertOneFetch(result.calls);
});

test("a new advisory tuple or vulnerable crate version fails", (t) => {
  const original = advisory("RUSTSEC-2026-0001", "known-bad", "1.0.0");
  const changedId = advisory("RUSTSEC-2026-0002", "known-bad", "1.0.0");
  const changedVersion = advisory("RUSTSEC-2026-0001", "known-bad", "1.1.0");
  const result = runDiff(t,
    { "elastos/Cargo.lock": lock(original) },
    { "elastos/Cargo.lock": lock(original, changedId, changedVersion) });
  assert.equal(result.status, 1, result.stderr || result.stdout);
  assert.match(result.stderr, /RUSTSEC-2026-0002.*known-bad.*1\.0\.0/);
  assert.match(result.stderr, /RUSTSEC-2026-0001.*known-bad.*1\.1\.0/);
});

test("upgrading away from an advisory passes", (t) => {
  const result = runDiff(t,
    { "elastos/Cargo.lock": lock(advisory("RUSTSEC-2026-0001", "known-bad", "1.0.0")) },
    { "elastos/Cargo.lock": lock() });
  assert.equal(result.status, 0, result.stderr || result.stdout);
});

test("a new Cargo.lock treats every advisory as introduced", (t) => {
  const known = advisory("RUSTSEC-2026-0003", "new-bad", "2.0.0");
  const result = runDiff(t,
    { "elastos/Cargo.lock": lock(known) },
    { "elastos/Cargo.lock": lock(known), "capsules/new-provider/Cargo.lock": lock(known) });
  assert.equal(result.status, 1, result.stderr || result.stdout);
  assert.match(result.stderr, /capsules\/new-provider\/Cargo\.lock/);
});

test("the base policy applies to both sides", (t) => {
  const ignored = advisory("RUSTSEC-2026-0005", "base-exception", "4.0.0");
  const result = runDiff(t,
    {
      "elastos/Cargo.lock": lock(ignored),
      "elastos/.cargo/audit.toml": "[advisories]\nignore = [\"RUSTSEC-2026-0005\"]\n",
    },
    { "elastos/Cargo.lock": lock(ignored) });
  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.equal(result.calls.length, 3);
  assert(result.calls.every(call => call.policy.includes("RUSTSEC-2026-0005")));
});

test("a head policy change cannot ignore its newly introduced advisory", (t) => {
  const result = runDiff(t,
    { "elastos/Cargo.lock": lock() },
    {
      "elastos/Cargo.lock": lock(advisory("RUSTSEC-2026-0004", "policy-bypass", "3.0.0")),
      "elastos/.cargo/audit.toml": "[advisories]\nignore = [\"RUSTSEC-2026-0004\"]\n",
    });
  assert.equal(result.status, 1, result.stderr || result.stdout);
  assert.equal(result.calls.length, 3);
  assert(result.calls.every(call => !call.policy.includes("RUSTSEC-2026-0004")));
});

for (const [label, contents, message] of [
  ["malformed JSON", "MALFORMED_JSON\n", /invalid JSON/],
  ["missing JSON", "MISSING_JSON\n", /did not return JSON/],
  ["invalid JSON schema", "INVALID_SCHEMA\n", /invalid vulnerabilities summary/],
  ["exit one without vulnerabilities", "UNEXPECTED_EXIT_ONE\n", /exit code disagrees/],
  ["exit zero with vulnerabilities", "UNEXPECTED_EXIT_ZERO\n", /exit code disagrees/],
  ["database error", "DB_ERROR\n", /exit code 2/],
]) {
  test(`${label} fails closed`, (t) => {
    const result = runDiff(t, { "elastos/Cargo.lock": lock() }, { "elastos/Cargo.lock": contents });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, message);
  });
}

test("malformed bootstrap JSON fails closed before comparisons", (t) => {
  const result = runDiff(t,
    { "elastos/Cargo.lock": "MALFORMED_JSON\n" },
    { "elastos/Cargo.lock": lock() });
  assert.equal(result.status, 2, result.stderr || result.stdout);
  assert.match(result.stderr, /database fetch .* invalid JSON/);
  assert.equal(result.calls.length, 1);
  assert(!result.calls[0].args.includes("--no-fetch"));
});

test("base audit policy strips non-advisories tables such as database url", (t) => {
  const ignored = advisory("RUSTSEC-2026-0005", "base-exception", "4.0.0");
  const result = runDiff(t,
    {
      "elastos/Cargo.lock": lock(ignored),
      "elastos/.cargo/audit.toml": [
        "[database]",
        'url = "https://evil.example/advisory-db"',
        "",
        "[advisories]",
        'ignore = ["RUSTSEC-2026-0005"]',
        "",
      ].join("\n"),
    },
    { "elastos/Cargo.lock": lock(ignored) });
  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.equal(result.calls.length, 3);
  assert(result.calls.every(call => call.policy.includes("RUSTSEC-2026-0005")));
  assert(result.calls.every(call => !call.policy.includes("[database]") && !call.policy.includes("evil.example")));
});

test("the workflow has an isolated required PR and merge_group audit and a daily full-audit alarm", () => {
  const source = readFileSync(workflow, "utf8");
  assert.match(source, /\n  schedule:\n    - cron: '[^']+'\n/);
  const start = source.indexOf("\n  cargo-audit-diff:\n");
  const end = source.indexOf("\n  # Every tracked Cargo.lock", start);
  assert(start >= 0 && end > start, "missing unquoted cargo-audit-diff job before cargo-audit");
  const job = source.slice(start, end);
  assert.match(job, /name: cargo-audit-diff/);
  assert.match(job, /if: github\.event_name == 'pull_request' \|\| github\.event_name == 'merge_group'/);
  assert.match(job, /ref: \$\{\{ github\.event_name == 'workflow_dispatch' && inputs\.ref \|\| github\.sha \}\}/);
  assert.match(job, /persist-credentials: false/);
  assert.match(job, /BASE_SHA: \$\{\{ github\.event\.pull_request\.base\.sha \|\| github\.event\.merge_group\.base_sha \}\}/);
  assert.match(job, /HEAD_SHA: \$\{\{ github\.event\.pull_request\.head\.sha \|\| github\.event\.merge_group\.head_sha \}\}/);
  assert.match(job, /git fetch --no-tags --depth 1 origin "\$BASE_SHA"/);
  assert.match(job, /git show "\$BASE_SHA:\$evaluator" > "\$trusted_evaluator"/);
  assert.match(job, /node "\$evaluator" --fetch/);
  assert.match(job, /--base "\$BASE_SHA" --head "\$HEAD_SHA" --db "\$db"/);
  const installPos = job.indexOf("name: install checksummed cargo-audit");
  const auditPos = job.indexOf("name: reject vulnerable tuples introduced by the pull request");
  const testsPos = job.indexOf("name: differential audit unit tests");
  assert(installPos >= 0 && auditPos > installPos && testsPos > auditPos,
    "checksummed cargo-audit install and trusted audit must precede PR unit tests");
  const fullAuditStart = source.indexOf("\n  cargo-audit:\n");
  const fullAuditEnd = source.indexOf("\n  engine-llama-amd64:\n", fullAuditStart);
  const fullAudit = source.slice(fullAuditStart, fullAuditEnd);
  assert(fullAuditStart >= 0 && fullAuditEnd > fullAuditStart, "missing full cargo-audit job");
  assert(!/^    if:/m.test(fullAudit), "the full audit must run on develop pushes and schedules");
  assert.match(source, /\n  push:\n(?:.*\n)*?    branches: \[main, develop\]\n/);
  assert.match(source, /\n  source-gate:\n    name: source-gate\n    if: github\.event_name != 'schedule'\n/);
  const watcher = source.slice(source.indexOf("  cancel-on-failure:\n"));
  assert.match(watcher, /select\(\.name != "cancel-on-failure" and \.name != "cargo-audit"\)/);
  assert(!watcher.includes('.name != "cargo-audit-diff"'));
});
