/**
 * BASTION
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 *
 * Supported upgrades. Mechanical, line-local rewrites that are safe to propose as a pull request for
 * an engineer to review. Anything that changes wire formats or stored data (ciphers, key exchange,
 * signature schemes) is planned, never rewritten automatically.
 */
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { AssessedFinding, Assessment, Finding } from "./types.js";

export interface UpgradeRule {
  readonly id: string;
  readonly description: string;
  /** Review note for the pull request: what can break. */
  readonly caution: string;
  readonly files: RegExp;
  readonly find: RegExp;
  readonly replace: string | ((substring: string, ...groups: string[]) => string);
  /** Whether this rule addresses a given finding (for plan "automatable" counts). */
  covers(f: Finding): boolean;
}

const JS = /\.(m|c)?(j|t)sx?$/i;
const PY = /\.py$/i;
const JAVA = /\.(java|kt|kts|scala)$/i;
const GO = /\.go$/i;
const SERVER = /\.(conf|cnf)$/i;

export const RULES: readonly UpgradeRule[] = [
  {
    id: "js-weak-hash", description: "Node createHash/createHmac: MD5 or SHA-1 to SHA-256",
    caution: "Digests change. Anything that stores or compares these digests (cache keys, ETags, stored checksums) needs a migration or dual-read period.",
    files: JS, find: /\bcreate(Hash|Hmac)\(\s*(['"`])(md5|sha1|sha-1)\2/gi, replace: (_s, fn: string, q: string) => `create${fn}(${q}sha256${q}`,
    covers: (f) => JS.test(f.file) && (f.algorithm === "md5" || f.algorithm === "sha1") && f.kind === "code",
  },
  {
    id: "py-weak-hash", description: "Python hashlib: MD5 or SHA-1 to SHA-256",
    caution: "Digests change; check stored values and interoperability. If MD5 is used only as a non-security checksum, pass usedforsecurity=False instead and waive the finding.",
    files: PY, find: /\bhashlib\.(?:md5|sha1)\(|\bhashlib\.new\(\s*(['"])(?:md5|sha1)\1/g, replace: (s: string) => (s.startsWith("hashlib.new") ? s.replace(/md5|sha1/, "sha256") : "hashlib.sha256("),
    covers: (f) => PY.test(f.file) && (f.algorithm === "md5" || f.algorithm === "sha1") && f.detector.includes("hashlib"),
  },
  {
    id: "java-weak-digest", description: "Java MessageDigest: MD5 or SHA-1 to SHA-256",
    caution: "Digests change; check stored values and interoperability.",
    files: JAVA, find: /\bMessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1|SHA)"/g, replace: 'MessageDigest.getInstance("SHA-256"',
    covers: (f) => JAVA.test(f.file) && (f.algorithm === "md5" || f.algorithm === "sha1") && f.detector.endsWith(":digest"),
  },
  {
    id: "js-rsa-size", description: "RSA key generation: modulus below 3072 bits to 3072",
    caution: "New keys only; existing keys and certificates are unaffected and must be rotated separately. Larger keys are slower to sign.",
    files: JS, find: /\bmodulusLength\s*:\s*(512|768|1024|2048)\b/g, replace: "modulusLength: 3072",
    covers: (f) => JS.test(f.file) && f.algorithm === "rsa" && f.bits !== undefined && f.bits < 3072,
  },
  {
    id: "js-tls-min", description: "Node TLS minVersion: TLS 1.0/1.1 to TLS 1.2",
    caution: "Clients that only speak TLS 1.0/1.1 will fail to connect. TLS 1.3 is required for post-quantum key exchange; raise to 'TLSv1.3' when clients allow.",
    files: JS, find: /\bminVersion\s*:\s*(['"`])TLSv1(?:\.1)?\1/g, replace: (_s, q: string) => `minVersion: ${q}TLSv1.2${q}`,
    covers: (f) => JS.test(f.file) && (f.algorithm === "tls1.0" || f.algorithm === "tls1.1") && f.detector.includes("tls-min"),
  },
  {
    id: "go-tls-min", description: "Go crypto/tls: VersionTLS10/11 and VersionSSL30 to VersionTLS12",
    caution: "Clients limited to TLS 1.0/1.1 will fail to connect.",
    files: GO, find: /\btls\.Version(?:TLS10|TLS11|SSL30)\b/g, replace: "tls.VersionTLS12",
    covers: (f) => GO.test(f.file) && ["tls1.0", "tls1.1", "ssl3"].includes(f.algorithm),
  },
  {
    id: "server-tls-protocols", description: "nginx/Apache protocol lists to TLS 1.2 and 1.3",
    caution: "Legacy clients will fail to connect. Test against your client population first.",
    files: SERVER, find: /^(\s*)(ssl_protocols|SSLProtocol|proxy_ssl_protocols)(\s+)[^;\n]*?(TLSv1(?:\.1)?\b|SSLv3|\ball\b)[^;\n]*(;?)\s*$/gm,
    replace: (_s, indent: string, key: string, sp: string, _weak: string, semi: string) => `${indent}${key}${sp}${key === "SSLProtocol" ? "-all +TLSv1.2 +TLSv1.3" : "TLSv1.2 TLSv1.3"}${semi}`,
    covers: (f) => SERVER.test(f.file) && ["tls1.0", "tls1.1", "ssl3"].includes(f.algorithm) && f.detector.includes("protocols"),
  },
  {
    id: "openssl-defaults", description: "OpenSSL config: default_md SHA-1/MD5 to SHA-256, default_bits below 3072 to 3072, MinProtocol to TLSv1.2",
    caution: "Affects newly issued requests and certificates only.",
    files: /\.cnf$|openssl[^/]*\.conf$/i, find: /^(\s*)(default_md\s*=\s*)(?:sha1|md5)\b|^(\s*)(default_bits\s*=\s*)(?:512|1024|2048)\b|^(\s*)(MinProtocol\s*=\s*)TLSv1(?:\.1)?\b/gm,
    replace: (s: string) => s.replace(/(default_md\s*=\s*)(sha1|md5)/, "$1sha256").replace(/(default_bits\s*=\s*)\d+/, "$13072").replace(/(MinProtocol\s*=\s*)TLSv1(\.1)?/, "$1TLSv1.2"),
    covers: (f) => /\.cnf$|openssl/i.test(f.file) && f.detector.match(/default-md|default-bits|min-protocol/) !== null,
  },
];

export interface Edit { readonly file: string; readonly line: number; readonly before: string; readonly after: string; readonly rule: string }
export interface UpgradeProposal { readonly edits: readonly Edit[]; readonly diff: string; readonly rulesUsed: readonly UpgradeRule[]; readonly pullRequestBody: string }

/** Compute line-local edits for every file that has an automatable finding. Does not write anything. */
export function proposeUpgrades(a: Assessment, root = a.scan.root): UpgradeProposal {
  const files = [...new Set(a.findings.filter((f) => RULES.some((r) => r.covers(f))).map((f) => f.file))].sort();
  const edits: Edit[] = [];
  const diffs: string[] = [];
  const used = new Set<UpgradeRule>();
  for (const file of files) {
    const abs = join(root, file);
    const original = readFileSync(abs, "utf8");
    const eol = original.includes("\r\n") ? "\r\n" : "\n";
    const lines = original.split(/\r?\n/);
    const next = [...lines];
    for (const rule of RULES) {
      if (!rule.files.test(file)) continue;
      for (let i = 0; i < next.length; i++) {
        const re = new RegExp(rule.find.source, rule.find.flags.replace("m", ""));
        const after = next[i]!.replace(re, rule.replace as never);
        if (after !== next[i]) { edits.push({ file, line: i + 1, before: next[i]!, after, rule: rule.id }); next[i] = after; used.add(rule); }
      }
    }
    if (next.some((l, i) => l !== lines[i])) diffs.push(unifiedDiff(file, lines, next));
    void eol;
  }
  const rulesUsed = RULES.filter((r) => used.has(r));
  return { edits, diff: diffs.join(""), rulesUsed, pullRequestBody: prBody(edits, rulesUsed, a) };
}

/** Write the proposed edits to disk. */
export function applyUpgrades(p: UpgradeProposal, root: string): string[] {
  const byFile = new Map<string, Edit[]>();
  for (const e of p.edits) { const g = byFile.get(e.file); if (g) g.push(e); else byFile.set(e.file, [e]); }
  for (const [file, es] of byFile) {
    const abs = join(root, file);
    const original = readFileSync(abs, "utf8");
    const eol = original.includes("\r\n") ? "\r\n" : "\n";
    const lines = original.split(/\r?\n/);
    for (const e of es) if (lines[e.line - 1] === e.before) lines[e.line - 1] = e.after;
    writeFileSync(abs, lines.join(eol));
  }
  return [...byFile.keys()];
}

/** Create a branch, apply, and commit, so the change can be pushed and opened as a pull request. */
export function commitUpgrades(p: UpgradeProposal, root: string, branch: string): string {
  const git = (...args: string[]) => execFileSync("git", args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  git("checkout", "-b", branch);
  const files = applyUpgrades(p, root);
  git("add", "--", ...files);
  git("commit", "-m", `bastion: post-quantum readiness upgrades (${p.edits.length} edits)`, "-m", p.rulesUsed.map((r) => `- ${r.description}`).join("\n"));
  return git("rev-parse", "HEAD");
}

function prBody(edits: readonly Edit[], rules: readonly UpgradeRule[], a: Assessment): string {
  const out = [
    "## Post-quantum readiness: supported upgrades", "",
    `BASTION found ${a.summary.total} cryptographic findings (${a.summary.critical} critical, ${a.summary.high} high). This pull request applies the ${edits.length} that can be rewritten mechanically. Everything else is in the migration plan (\`bastion plan\`).`, "",
    "### Changes", "",
    ...rules.map((r) => `- **${r.description}** (${edits.filter((e) => e.rule === r.id).length})`), "",
    "### Review before merging", "",
    ...rules.map((r) => `- ${r.caution}`), "",
    "### Edits", "",
    ...edits.slice(0, 100).map((e) => `- \`${e.file}:${e.line}\` ${e.rule}`),
    ...(edits.length > 100 ? [`- … and ${edits.length - 100} more`] : []), "",
    "Validate with `bastion validate --baseline <scan.json>` after merging: it rescans and confirms each finding is resolved.",
  ];
  return out.join("\n");
}

/** A unified diff for line-for-line replacements (no insertions or deletions), three lines of context. */
export function unifiedDiff(file: string, a: string[], b: string[]): string {
  const changed = a.map((l, i) => l !== b[i]);
  const out: string[] = [`--- a/${file}`, `+++ b/${file}`];
  let i = 0;
  while (i < a.length) {
    if (!changed[i]) { i++; continue; }
    const start = Math.max(0, i - 3);
    let end = i;
    while (end < a.length) {
      let next = end + 1;
      while (next < a.length && !changed[next] && next - end <= 6) next++;
      if (next < a.length && changed[next] && next - end <= 6) end = next; else break;
    }
    const stop = Math.min(a.length, end + 4);
    const len = stop - start;
    out.push(`@@ -${start + 1},${len} +${start + 1},${len} @@`);
    for (let k = start; k < stop; k++) {
      if (changed[k]) { out.push(`-${a[k]}`); out.push(`+${b[k]}`); } else out.push(` ${a[k]}`);
    }
    i = stop;
  }
  return out.join("\n") + "\n";
}

export type { AssessedFinding };
