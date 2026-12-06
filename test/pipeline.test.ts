import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { assess, assessFinding, check, compare, moscaUrgent, plan, planMarkdown, proposeUpgrades, applyUpgrades, commitUpgrades, scan, selfTest, toCbom, toSarif, validateCbom, type Finding } from "../src/index.js";
import { main } from "../src/cli.js";
import { LEGACY_APP, project } from "./helpers.js";

const NOW = new Date("2026-12-07T00:00:00Z");
const f = (over: Partial<Finding>): Finding => ({ id: "x", algorithm: "rsa", kind: "code", file: "a.ts", line: 1, snippet: "", detector: "t", confidence: "high", usage: "unknown", ...over });

test("risk: broken today, harvest-now-decrypt-later, signatures, margins", () => {
  assert.equal(assessFinding(f({ algorithm: "md5", usage: "hashing" }), { now: NOW }).risk, "critical");
  assert.equal(assessFinding(f({ algorithm: "md5", usage: "integrity" }), { now: NOW }).risk, "medium", "HMAC-MD5 is deprecated, not broken");
  assert.equal(assessFinding(f({ algorithm: "rsa", bits: 1024 }), { now: NOW }).risk, "critical");
  assert.equal(assessFinding(f({ algorithm: "ecdh", usage: "key-exchange" }), { now: NOW }).risk, "high");
  assert.equal(assessFinding(f({ algorithm: "ecdsa", usage: "signature" }), { now: NOW }).risk, "medium");
  assert.equal(assessFinding(f({ algorithm: "aes-128", usage: "encryption" }), { now: NOW }).risk, "low");
  assert.equal(assessFinding(f({ algorithm: "ml-kem-768", usage: "key-exchange" }), { now: NOW }).risk, "none");
  assert.equal(assessFinding(f({ algorithm: "x25519mlkem768", usage: "key-exchange" }), { now: NOW }).risk, "none");
  assert.equal(assessFinding(f({ algorithm: "ed25519", usage: "signature", meta: { privateKey: true } }), { now: NOW }).risk, "high", "committed private key");
});

test("Mosca's inequality decides urgency", () => {
  assert.equal(moscaUrgent({ dataLifetimeYears: 10, migrationYears: 3, quantumThreatYear: 2035 }, NOW), true, "10 + 3 > 9");
  assert.equal(moscaUrgent({ dataLifetimeYears: 1, migrationYears: 1, quantumThreatYear: 2035 }, NOW), false, "1 + 1 < 9");
  assert.equal(assessFinding(f({ algorithm: "ecdh", usage: "key-exchange" }), { now: NOW, dataLifetimeYears: 1, migrationYears: 1 }).urgent, false);
  assert.equal(assessFinding(f({ algorithm: "ecdh", usage: "key-exchange" }), { now: NOW }).urgent, true);
});

test("CBOM is CycloneDX 1.6 with evidence for every component", () => {
  const a = assess(scan(project(LEGACY_APP)), { now: NOW });
  const cbom = toCbom(a, { name: "halcyon-treasury" });
  assert.deepEqual(validateCbom(cbom), []);
  assert.equal(cbom.specVersion, "1.6");
  const md5 = cbom.components.find((c) => c.name === "MD5")!;
  assert.equal((md5.cryptoProperties as { algorithmProperties: { primitive: string } }).algorithmProperties.primitive, "hash");
  assert.ok(md5.evidence.occurrences.some((o) => o.location === "src/auth.ts" && o.line === 2));
  assert.ok(cbom.components.some((c) => c.type === "library" && c.name === "pycrypto"));
  assert.ok(cbom.components.some((c) => (c.cryptoProperties as { assetType?: string } | undefined)?.assetType === "protocol"));
  const mlkem = cbom.components.find((c) => c.name.startsWith("X25519MLKEM768"))!;
  assert.equal((mlkem.cryptoProperties as { algorithmProperties: { nistQuantumSecurityLevel: number } }).algorithmProperties.nistQuantumSecurityLevel, 3);
});

test("plan is phased: broken first, then confidentiality, then signatures", () => {
  const p = plan(assess(scan(project(LEGACY_APP)), { now: NOW }));
  assert.equal(p.phases[0]!.title, "Fix what is broken today");
  assert.ok(p.phases[0]!.items.some((i) => i.algorithm === "md5" && i.automatable === 1));
  const conf = p.phases.find((ph) => ph.title.startsWith("Protect confidentiality"))!;
  assert.ok(conf.items.some((i) => i.algorithm === "ecdh" && i.urgent));
  const sig = p.phases.find((ph) => ph.title.startsWith("Migrate signatures"))!;
  assert.ok(sig.items.some((i) => i.algorithm === "ecdsa"));
  const md = planMarkdown(p);
  assert.match(md, /# Post-quantum migration plan/);
  assert.match(md, /ML-KEM-768/);
});

test("upgrades: reviewable diff, apply, then validate against the baseline", () => {
  const root = project(LEGACY_APP);
  const before = scan(root);
  const a = assess(before, { now: NOW });
  const p = proposeUpgrades(a);
  const rules = new Set(p.edits.map((e) => e.rule));
  for (const r of ["js-weak-hash", "py-weak-hash", "java-weak-digest", "js-rsa-size", "js-tls-min", "go-tls-min", "server-tls-protocols"]) assert.ok(rules.has(r), `rule ${r} applied`);
  assert.match(p.diff, /^--- a\/src\/auth\.ts\n\+\+\+ b\/src\/auth\.ts\n@@ /m);
  assert.match(p.diff, /^-export const digest = \(s: string\) => createHash\("md5"\)/m);
  assert.match(p.diff, /^\+export const digest = \(s: string\) => createHash\("sha256"\)/m);
  assert.match(p.pullRequestBody, /Review before merging/);

  applyUpgrades(p, root);
  assert.match(readFileSync(join(root, "deploy/nginx.conf"), "utf8"), /ssl_protocols TLSv1\.2 TLSv1\.3;/);
  assert.match(readFileSync(join(root, "src/auth.ts"), "utf8"), /modulusLength: 3072/);
  const after = scan(root);
  const cmp = compare(before, after);
  assert.equal(cmp.introduced.length, 0, JSON.stringify(cmp.introduced));
  for (const alg of ["md5", "sha1", "tls1.0", "tls1.1"]) assert.ok(cmp.resolved.some((x) => x.algorithm === alg), `${alg} resolved`);
  assert.ok(!after.findings.some((x) => x.algorithm === "md5"));
  assert.equal(proposeUpgrades(assess(after, { now: NOW })).edits.length, 0, "idempotent");
});

test("upgrades can be committed on a branch for a pull request", () => {
  const root = project({ "src/a.ts": 'import { createHash } from "node:crypto";\nexport const h = createHash("sha1");\n' });
  const git = (...args: string[]) => execFileSync("git", args, { cwd: root, encoding: "utf8" });
  git("init", "-q", "-b", "main"); git("config", "user.email", "ci@example.invalid"); git("config", "user.name", "ci"); git("add", "."); git("commit", "-qm", "init");
  const sha = commitUpgrades(proposeUpgrades(assess(scan(root))), root, "bastion/pqc");
  assert.match(sha, /^[0-9a-f]{40}$/);
  assert.equal(git("branch", "--show-current").trim(), "bastion/pqc");
  assert.match(git("show", "--stat", "HEAD"), /src\/a\.ts/);
});

test("policy guardrail: retired algorithms fail, waivers apply and expire, SARIF output", () => {
  const a = assess(scan(project(LEGACY_APP)), { now: NOW });
  const r = check(a, undefined, NOW);
  assert.equal(r.passed, false);
  assert.ok(r.violations.some((v) => v.rule === "retired" && v.finding.algorithm === "md5"));
  const waived = check(a, { failOn: "critical", retire: ["md5"], waivers: [{ algorithm: "md5", path: "src/**", reason: "legacy cache key", expires: "2027-06-30" }, { path: "**", algorithm: "rsa", reason: "x", expires: "2020-01-01" }] }, NOW);
  assert.ok(waived.waived.some((w) => w.finding.algorithm === "md5"));
  assert.ok(!waived.violations.some((v) => v.finding.algorithm === "md5"));
  assert.equal(waived.expiredWaivers.length, 1);
  const clean = assess(scan(project({ "a.ts": 'createHash("sha256"); createHash("sha384")' })), { now: NOW });
  assert.equal(check(clean, undefined, NOW).passed, true);
  const sarif = toSarif(a, r) as { version: string; runs: Array<{ results: Array<{ level: string; ruleId: string }> }> };
  assert.equal(sarif.version, "2.1.0");
  assert.ok(sarif.runs[0]!.results.some((x) => x.ruleId === "bastion/md5" && x.level === "error"));
});

test("self-test: hybrid X25519 + ML-KEM-768 and ML-DSA-65 on this runtime", () => {
  const st = selfTest();
  assert.equal(st.ok, true, JSON.stringify(st.checks, null, 2));
  assert.ok(st.checks.slice(0, 3).every((c) => c.ok));
});

test("cli: scan json, cbom, check exit code", async () => {
  const root = project(LEGACY_APP);
  const out: string[] = [];
  const write = process.stdout.write.bind(process.stdout);
  process.stdout.write = ((s: string) => { out.push(String(s)); return true; }) as typeof process.stdout.write;
  try {
    assert.equal(await main(["scan", root, "--format", "json"]), 0);
    const parsed = JSON.parse(out.join(""));
    assert.ok(parsed.findings.length > 20);
    out.length = 0;
    assert.equal(await main(["cbom", root]), 0);
    assert.equal(JSON.parse(out.join("")).bomFormat, "CycloneDX");
    out.length = 0;
    assert.equal(await main(["check", root, "--format", "json"]), 1);
    assert.equal(JSON.parse(out.join("")).passed, false);
  } finally { process.stdout.write = write; }
  assert.equal(await main(["nope"]), 2);
});

test("cli validate: upgrades pass against the baseline; a new weak algorithm fails", async () => {
  const root = project(LEGACY_APP);
  const { writeFileSync } = await import("node:fs");
  const baseline = join(root, ".baseline.json");
  writeFileSync(baseline, JSON.stringify(scan(root)));
  applyUpgrades(proposeUpgrades(assess(scan(root), { now: NOW })), root);
  const log = console.log; console.log = () => {};
  try {
    assert.equal(await main(["validate", root, "--baseline", baseline]), 0);
    writeFileSync(join(root, "src/new.ts"), 'import { createHash } from "node:crypto";\nexport const h = createHash("md5");\n');
    assert.equal(await main(["validate", root, "--baseline", baseline]), 1);
  } finally { console.log = log; }
});
