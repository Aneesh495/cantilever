// CLI exit-status tests: run bin/cantilever.js the way a shell script would
// and check that failures are reported through the process exit status.
// Requires a prior `spago build` (npm run test:cli does that).
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const cli = path.join(repoRoot, "bin", "cantilever.js");
let work;

function run(...args) {
  const r = spawnSync(process.execPath, [cli, ...args], { cwd: work, encoding: "utf8" });
  return { status: r.status, out: r.stdout + r.stderr };
}

before(() => {
  work = mkdtempSync(path.join(tmpdir(), "cantilever-cli-"));
  assert.equal(run("init-ca", "--out-dir", "pki-a").status, 0);
  assert.equal(run("init-ca", "--out-dir", "pki-b").status, 0);
  writeFileSync(path.join(work, "garbage.pem"), "not a certificate\n");
});

after(() => rmSync(work, { recursive: true, force: true }));

test("help and version exit 0", () => {
  assert.equal(run("help").status, 0);
  assert.equal(run("version").status, 0);
  assert.equal(run().status, 0);
});

test("unknown command is a usage error (exit 2)", () => {
  const r = run("frobnicate");
  assert.equal(r.status, 2);
  assert.match(r.out, /Unknown or malformed command/);
});

test("validate-path with missing operands is a usage error (exit 2)", () => {
  assert.equal(run("validate-path", "pki-a/root_ca.crt").status, 2);
});

test("validate-path succeeds for a chain issued by the trusted root", () => {
  const r = run("validate-path", "pki-a/root_ca.crt", "pki-a/intermediate_ca.crt");
  assert.equal(r.status, 0, r.out);
  assert.match(r.out, /\[SUCCESS\]/);
});

test("validate-path exits 1 when the signature does not chain to the root", () => {
  const r = run("validate-path", "pki-a/root_ca.crt", "pki-b/intermediate_ca.crt");
  assert.equal(r.status, 1, r.out);
  assert.match(r.out, /\[FAILURE\]/);
});

test("validate-path exits 1 when the trust root does not parse", () => {
  assert.equal(run("validate-path", "garbage.pem", "pki-a/intermediate_ca.crt").status, 1);
});

test("inspect-cert exits 0 for a certificate and 1 for garbage", () => {
  assert.equal(run("inspect-cert", "pki-a/root_ca.crt").status, 0);
  const r = run("inspect-cert", "garbage.pem");
  assert.equal(r.status, 1);
  assert.match(r.out, /\[ERROR\] Failed to parse certificate/);
});

test("inspect-csr exits 1 for garbage", () => {
  assert.equal(run("inspect-csr", "garbage.pem").status, 1);
});
