#!/usr/bin/env node

import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, posix, resolve } from "node:path";

const policyPath = "elastos/.cargo/audit.toml";
const maxOutput = 32 * 1024 * 1024;

function usage() {
  return "usage: cargo-audit-diff.mjs --base REF --head REF --db PATH [--fetch] [--repo PATH] [--cargo-audit PATH]";
}

function parseArgs(argv) {
  const options = { repo: ".", cargoAudit: "cargo-audit", fetch: false };
  const names = new Map([
    ["--base", "base"],
    ["--head", "head"],
    ["--db", "db"],
    ["--repo", "repo"],
    ["--cargo-audit", "cargoAudit"],
  ]);
  for (let index = 0; index < argv.length;) {
    if (argv[index] === "--fetch") {
      options.fetch = true;
      index += 1;
      continue;
    }
    const key = names.get(argv[index]);
    const value = argv[index + 1];
    if (!key || !value) throw new Error(usage());
    options[key] = value;
    index += 2;
  }
  for (const key of ["base", "head", "db"]) {
    if (!options[key]) throw new Error(usage());
  }
  options.repo = resolve(options.repo);
  options.db = resolve(options.db);
  return options;
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    encoding: null,
    maxBuffer: maxOutput,
    ...options,
  });
  if (result.error) throw new Error(`${command} could not run: ${result.error.message}`);
  if (result.signal) throw new Error(`${command} stopped on signal ${result.signal}`);
  return result;
}

function git(repo, args, label) {
  const result = run("git", ["-C", repo, ...args]);
  if (result.status !== 0) {
    const detail = result.stderr.toString("utf8").trim();
    throw new Error(`${label} failed${detail ? `: ${detail}` : ""}`);
  }
  return result.stdout;
}

function resolveCommit(repo, reference, label) {
  const output = git(repo, ["rev-parse", "--verify", `${reference}^{commit}`], `resolving ${label}`)
    .toString("utf8").trim();
  if (!/^[0-9a-f]{40,64}$/.test(output)) throw new Error(`${label} did not resolve to a commit`);
  return output;
}

function treePaths(repo, commit) {
  const output = git(repo, ["ls-tree", "-r", "-z", "--name-only", commit, "--"], `listing ${commit}`)
    .toString("utf8");
  if (output.includes("\uFFFD")) throw new Error(`${commit} contains a path that is not valid UTF-8`);
  return output.split("\0").filter(Boolean);
}

function safePath(path) {
  return path !== "" && !posix.isAbsolute(path) && posix.normalize(path) === path &&
    path !== ".." && !path.startsWith("../");
}

function gitFile(repo, commit, path) {
  if (!safePath(path)) throw new Error(`unsafe repository path: ${JSON.stringify(path)}`);
  return git(repo, ["show", `${commit}:${path}`], `reading ${path} from ${commit}`);
}

const advisoryIdPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$/;

function stripTomlComments(source) {
  let out = "";
  let quote = null;
  let escape = false;
  for (let i = 0; i < source.length; i += 1) {
    const ch = source[i];
    if (quote) {
      out += ch;
      if (quote === '"' && escape) {
        escape = false;
      } else if (quote === '"' && ch === "\\") {
        escape = true;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      out += ch;
      continue;
    }
    if (ch === "#") {
      while (i < source.length && source[i] !== "\n") i += 1;
      if (i < source.length) out += "\n";
      continue;
    }
    out += ch;
  }
  return out;
}

function sanitizeBaseAuditPolicy(contents) {
  const text = Buffer.isBuffer(contents) ? contents.toString("utf8") : String(contents);
  const stripped = stripTomlComments(text);
  // Extract only the [advisories] section so base [database] or other tables
  // cannot retarget --fetch when cargo-audit reads .cargo/audit.toml.
  const lines = stripped.split(/\r?\n/);
  let inAdvisories = false;
  const advisoryLines = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const header = trimmed.match(/^\[([^\]]+)\]$/);
    if (header) {
      inAdvisories = header[1].trim() === "advisories";
      continue;
    }
    if (inAdvisories) advisoryLines.push(line);
  }
  const block = advisoryLines.join("\n");
  const match = block.match(/(?:^|\n)\s*ignore\s*=\s*\[([\s\S]*?)\]/);
  if (!match) {
    if (/(?:^|\n)\s*ignore\s*=/.test(block)) {
      throw new Error("base audit policy [advisories].ignore is malformed");
    }
    return "[advisories]\nignore = []\n";
  }
  const body = match[1].trim();
  const ids = [];
  if (body) {
    const itemPattern = /"([^"\\]+)"|'([^']+)'/g;
    let lastIndex = 0;
    let token;
    while ((token = itemPattern.exec(body)) !== null) {
      const gap = body.slice(lastIndex, token.index).trim();
      if (gap && gap !== ",") {
        throw new Error("base audit policy [advisories].ignore contains unexpected syntax");
      }
      const id = token[1] ?? token[2];
      if (!advisoryIdPattern.test(id)) {
        throw new Error(`base audit policy contains invalid advisory id: ${JSON.stringify(id)}`);
      }
      ids.push(id);
      lastIndex = itemPattern.lastIndex;
    }
    const trailing = body.slice(lastIndex).trim();
    if (trailing && trailing !== ",") {
      throw new Error("base audit policy [advisories].ignore contains trailing non-string tokens");
    }
  }
  return ids.length === 0
    ? "[advisories]\nignore = []\n"
    : `[advisories]\nignore = [\n${ids.map(id => `  ${JSON.stringify(id)},`).join("\n")}\n]\n`;
}

function writeSnapshotFile(root, path, contents) {
  if (!safePath(path)) throw new Error(`unsafe repository path: ${JSON.stringify(path)}`);
  const target = join(root, ...path.split("/"));
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, contents);
  return target;
}

function validateReport(report, label) {
  if (!report || typeof report !== "object" || Array.isArray(report)) {
    throw new Error(`${label} JSON report is not an object`);
  }
  const vulnerabilities = report.vulnerabilities;
  if (!vulnerabilities || typeof vulnerabilities !== "object" || Array.isArray(vulnerabilities) ||
      typeof vulnerabilities.found !== "boolean" ||
      !Number.isSafeInteger(vulnerabilities.count) || vulnerabilities.count < 0 ||
      !Array.isArray(vulnerabilities.list)) {
    throw new Error(`${label} JSON has an invalid vulnerabilities summary`);
  }
  if (vulnerabilities.count !== vulnerabilities.list.length ||
      vulnerabilities.found !== (vulnerabilities.count > 0)) {
    throw new Error(`${label} JSON has an inconsistent vulnerabilities summary`);
  }
  return vulnerabilities.list.map((item, index) => {
    const advisory = item?.advisory?.id;
    const name = item?.package?.name;
    const version = item?.package?.version;
    if (![advisory, name, version].every(value => typeof value === "string" && value.length > 0)) {
      throw new Error(`${label} JSON vulnerability ${index} has no advisory/package/version tuple`);
    }
    return { advisory, name, version };
  });
}

function auditLock({ cargoAudit, db, environment, workingDirectory }, lockfile, label, fetch = false) {
  const args = [
    "audit",
    "--db", db,
    "--no-yanked",
    "--json",
    "--file", lockfile,
  ];
  if (!fetch) args.push("--no-fetch");
  const result = run(cargoAudit, args, { cwd: workingDirectory, env: environment });
  if (result.status !== 0 && result.status !== 1) {
    const detail = result.stderr.toString("utf8").trim();
    throw new Error(`${label} cargo-audit failed with exit code ${result.status}${detail ? `: ${detail}` : ""}`);
  }
  const output = result.stdout.toString("utf8").trim();
  if (!output) throw new Error(`${label} cargo-audit did not return JSON`);
  let report;
  try {
    report = JSON.parse(output);
  } catch (error) {
    throw new Error(`${label} cargo-audit returned invalid JSON: ${error.message}`);
  }
  const findings = validateReport(report, label);
  if ((result.status === 1) !== (findings.length > 0)) {
    throw new Error(`${label} cargo-audit exit code disagrees with its vulnerability report`);
  }
  return findings;
}

function findingKey({ advisory, name, version }) {
  return JSON.stringify([advisory, name, version]);
}

function main() {
  const options = parseArgs(process.argv.slice(2));
  options.base = resolveCommit(options.repo, options.base, "base");
  options.head = resolveCommit(options.repo, options.head, "head");

  const basePaths = treePaths(options.repo, options.base);
  const headPaths = treePaths(options.repo, options.head);
  const basePathSet = new Set(basePaths);
  const headPathSet = new Set(headPaths);
  const lockPaths = [...new Set([...basePaths, ...headPaths]
    .filter(path => path === "Cargo.lock" || path.endsWith("/Cargo.lock")))].sort();
  if (lockPaths.length === 0) throw new Error("base and head contain no tracked Cargo.lock files");

  const temporaryRoot = mkdtempSync(join(tmpdir(), "cargo-audit-diff-"));
  try {
    const policyRoot = join(temporaryRoot, "policy");
    const workingDirectory = join(policyRoot, "elastos");
    const isolatedHome = join(temporaryRoot, "home");
    const isolatedCargoHome = join(temporaryRoot, "cargo-home");
    mkdirSync(workingDirectory, { recursive: true });
    mkdirSync(isolatedHome);
    mkdirSync(isolatedCargoHome);
    if (basePathSet.has(policyPath)) {
      writeSnapshotFile(policyRoot, policyPath, sanitizeBaseAuditPolicy(gitFile(options.repo, options.base, policyPath)));
    }

    const runner = {
      cargoAudit: options.cargoAudit,
      db: options.db,
      workingDirectory,
      environment: {
        ...process.env,
        HOME: isolatedHome,
        CARGO_HOME: isolatedCargoHome,
      },
    };
    if (options.fetch) {
      const bootstrapPath = lockPaths.find(path => basePathSet.has(path));
      if (!bootstrapPath) throw new Error("base contains no tracked Cargo.lock file for the database fetch");
      const bootstrapLock = writeSnapshotFile(join(temporaryRoot, "bootstrap"), bootstrapPath,
        gitFile(options.repo, options.base, bootstrapPath));
      auditLock(runner, bootstrapLock, `database fetch with base ${bootstrapPath}`, true);
    }
    const baseFindings = new Map();
    const headFindings = new Map();
    for (const path of lockPaths) {
      if (basePathSet.has(path)) {
        const lockfile = writeSnapshotFile(join(temporaryRoot, "base"), path,
          gitFile(options.repo, options.base, path));
        baseFindings.set(path, auditLock(runner, lockfile, `base ${path}`));
      }
      if (headPathSet.has(path)) {
        const lockfile = writeSnapshotFile(join(temporaryRoot, "head"), path,
          gitFile(options.repo, options.head, path));
        headFindings.set(path, auditLock(runner, lockfile, `head ${path}`));
      }
    }

    const introduced = [];
    for (const path of lockPaths) {
      const existing = new Set((baseFindings.get(path) ?? []).map(findingKey));
      for (const finding of headFindings.get(path) ?? []) {
        if (!existing.has(findingKey(finding))) introduced.push({ path, ...finding });
      }
    }
    if (introduced.length > 0) {
      console.error(`cargo-audit-diff: ${introduced.length} vulnerable tuple(s) introduced by the head:`);
      for (const finding of introduced) {
        console.error(`${finding.path}: ${finding.advisory} ${finding.name} ${finding.version}`);
      }
      process.exitCode = 1;
      return;
    }
    console.log(`cargo-audit-diff: no vulnerable tuples introduced across ${lockPaths.length} lockfile(s)`);
  } finally {
    rmSync(temporaryRoot, { recursive: true, force: true });
  }
}

try {
  main();
} catch (error) {
  console.error(`cargo-audit-diff: ${error.message}`);
  process.exitCode = 2;
}
