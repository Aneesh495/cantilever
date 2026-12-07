// `cantilever revoke` must sign the CRL with --ca-key, the key of --ca-cert.
// Signature checks use the openssl CLI when it is installed.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const cli = path.join(repoRoot, "bin", "cantilever.js");
const haveOpenssl = spawnSync("openssl", ["version"]).status === 0;
let work;

function run(...args) {
  const r = spawnSync(process.execPath, [cli, ...args], { cwd: work, encoding: "utf8" });
  return { status: r.status, out: r.stdout + r.stderr };
}

function opensslVerify(crl, caCert) {
  return spawnSync("openssl", ["crl", "-in", crl, "-noout", "-CAfile", caCert, "-verify"], { cwd: work, encoding: "utf8" });
}

before(() => {
  work = mkdtempSync(path.join(tmpdir(), "cantilever-revoke-"));
  assert.equal(run("init-ca", "--out-dir", "pki-a").status, 0);
  assert.equal(run("init-ca", "--out-dir", "pki-b").status, 0);
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  writeFileSync(path.join(work, "ec.key"), privateKey.export({ type: "pkcs8", format: "pem" }));
});

after(() => rmSync(work, { recursive: true, force: true }));

test("revoke signs the CRL with the CA key", { skip: !haveOpenssl && "openssl not installed" }, () => {
  const r = run("revoke", "--ca-key", "pki-a/intermediate_ca.key", "--ca-cert", "pki-a/intermediate_ca.crt",
    "--serial", "4242", "--out-crl", "a.crl");
  assert.equal(r.status, 0, r.out);
  const v = opensslVerify("a.crl", "pki-a/intermediate_ca.crt");
  assert.equal(v.status, 0, v.stdout + v.stderr);
  assert.match(v.stdout + v.stderr, /verify OK/);
});

test("revoke refuses a key that does not belong to --ca-cert", () => {
  const r = run("revoke", "--ca-key", "pki-b/intermediate_ca.key", "--ca-cert", "pki-a/intermediate_ca.crt",
    "--serial", "4242", "--out-crl", "mismatch.crl");
  assert.equal(r.status, 1, r.out);
  assert.match(r.out, /does not match/);
  assert.equal(existsSync(path.join(work, "mismatch.crl")), false);
});

test("revoke refuses a non-RSA or non-key file", () => {
  assert.equal(run("revoke", "--ca-key", "ec.key", "--ca-cert", "pki-a/intermediate_ca.crt", "--serial", "1").status, 1);
  assert.equal(run("revoke", "--ca-key", "pki-a/intermediate_ca.crt", "--ca-cert", "pki-a/intermediate_ca.crt", "--serial", "1").status, 1);
});

// RFC 5280: conforming issuers set nextUpdate (5.1.2.5) and use a
// monotonically increasing cRLNumber (5.2.3). Previously nextUpdate was
// omitted and every CRL was number 1.
test("revoke sets nextUpdate and an increasing cRLNumber", { skip: !haveOpenssl && "openssl not installed" }, () => {
  const before = Math.floor(Date.now() / 1000);
  const r = run("revoke", "--ca-key", "pki-a/intermediate_ca.key", "--ca-cert", "pki-a/intermediate_ca.crt",
    "--serial", "77", "--out-crl", "meta.crl");
  assert.equal(r.status, 0, r.out);
  const t = spawnSync("openssl", ["crl", "-in", "meta.crl", "-noout", "-lastupdate", "-nextupdate", "-crlnumber"], { cwd: work, encoding: "utf8" });
  assert.equal(t.status, 0, t.stderr);
  const last = /lastUpdate=(.*)/.exec(t.stdout);
  const next = /nextUpdate=(.*)/.exec(t.stdout);
  assert.ok(next && next[1] !== "NONE", `nextUpdate missing:\n${t.stdout}`);
  const days = (Date.parse(next[1]) - Date.parse(last[1])) / 86400000;
  assert.equal(days, 7, t.stdout);
  const num = parseInt(/crlNumber=(?:0x)?([0-9A-Fa-f]+)/.exec(t.stdout)[1], 16);
  assert.ok(num >= before, `crlNumber ${num} should be the issuance time (>= ${before})`);
});
