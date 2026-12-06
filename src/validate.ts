/**
 * BASTION
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 *
 * Validation, two ways:
 *  1. A runtime self-test: does this environment actually provide the target algorithms? It performs a
 *     real hybrid X25519 + ML-KEM-768 key agreement and an ML-DSA-65 signature with the platform's own
 *     cryptography (Node 24+ / OpenSSL 3.5), and checks known-answer properties.
 *  2. A before/after comparison: after upgrades are merged, rescan and prove each finding is resolved
 *     and nothing new was introduced.
 */
import * as nodeCrypto from "node:crypto";
import { createHash, diffieHellman, generateKeyPairSync, hkdfSync, sign, verify, type KeyObject } from "node:crypto";

// ML-KEM arrived in Node 24.7. Look the functions up at call time so the scanner still loads on Node 20 and 22.
type Kem = { encapsulate(k: KeyObject): { sharedKey: Buffer; ciphertext: Buffer }; decapsulate(k: KeyObject, c: Buffer): Buffer };
const kem = (): Kem => {
  const c = nodeCrypto as unknown as Partial<Kem>;
  if (typeof c.encapsulate !== "function" || typeof c.decapsulate !== "function") throw new Error(`ML-KEM needs Node 24.7 or later (this is ${process.versions.node})`);
  return c as Kem;
};
const encapsulate = (k: KeyObject) => kem().encapsulate(k);
const decapsulate = (k: KeyObject, c: Buffer) => kem().decapsulate(k, c);
import type { Finding, ScanResult } from "./types.js";

export interface SelfTestCheck { readonly name: string; readonly ok: boolean; readonly detail: string }
export interface SelfTestResult { readonly ok: boolean; readonly runtime: string; readonly checks: readonly SelfTestCheck[] }

function attempt(name: string, fn: () => string): SelfTestCheck {
  try { return { name, ok: true, detail: fn() }; } catch (e) { return { name, ok: false, detail: (e as Error).message }; }
}

export function selfTest(): SelfTestResult {
  const checks: SelfTestCheck[] = [
    attempt("ML-KEM-768 encapsulate / decapsulate (FIPS 203)", () => {
      const kp = generateKeyPairSync("ml-kem-768" as never);
      const { sharedKey, ciphertext } = encapsulate(kp.publicKey);
      const back = decapsulate(kp.privateKey, ciphertext);
      if (!Buffer.from(back).equals(Buffer.from(sharedKey))) throw new Error("decapsulated secret differs");
      if (ciphertext.length !== 1088) throw new Error(`ciphertext is ${ciphertext.length} bytes, expected 1088`);
      return `shared secret ${sharedKey.length} bytes, ciphertext ${ciphertext.length} bytes`;
    }),
    attempt("Hybrid X25519 + ML-KEM-768 key agreement", () => {
      // bastion-ignore: X25519 here is the classical half of the hybrid under test.
      const a = generateKeyPairSync("x25519"), b = generateKeyPairSync("x25519");
      const kem = generateKeyPairSync("ml-kem-768" as never);
      const { sharedKey: pqA, ciphertext } = encapsulate(kem.publicKey);
      const pqB = decapsulate(kem.privateKey, ciphertext);
      const ecA = diffieHellman({ privateKey: a.privateKey, publicKey: b.publicKey });
      const ecB = diffieHellman({ privateKey: b.privateKey, publicKey: a.publicKey });
      // X25519MLKEM768 concatenates the ML-KEM secret first, then X25519 (draft-ietf-tls-ecdhe-mlkem).
      const kA = Buffer.from(hkdfSync("sha256", Buffer.concat([pqA, ecA]), Buffer.alloc(0), "bastion hybrid self-test", 32));
      const kB = Buffer.from(hkdfSync("sha256", Buffer.concat([Buffer.from(pqB), ecB]), Buffer.alloc(0), "bastion hybrid self-test", 32));
      if (!kA.equals(kB)) throw new Error("hybrid secrets differ");
      return `both parties derived the same 32-byte key (${createHash("sha256").update(kA).digest("hex").slice(0, 12)}…)`;
    }),
    attempt("ML-DSA-65 sign / verify (FIPS 204)", () => {
      const kp = generateKeyPairSync("ml-dsa-65" as never);
      const msg = Buffer.from("bastion self-test");
      const sig = sign(null, msg, kp.privateKey);
      if (!verify(null, msg, kp.publicKey, sig)) throw new Error("signature did not verify");
      if (verify(null, Buffer.from("bastion self-test!"), kp.publicKey, sig)) throw new Error("signature verified over altered message");
      if (sig.length !== 3309) throw new Error(`signature is ${sig.length} bytes, expected 3309`);
      return `signature ${sig.length} bytes; altered message rejected`;
    }),
    attempt("SLH-DSA-SHA2-128s sign / verify (FIPS 205)", () => {
      const kp = generateKeyPairSync("slh-dsa-sha2-128s" as never);
      const msg = Buffer.from("bastion self-test");
      const sig = sign(null, msg, kp.privateKey);
      if (!verify(null, msg, kp.publicKey, sig)) throw new Error("signature did not verify");
      return `signature ${sig.length} bytes`;
    }),
  ];
  // SLH-DSA is optional: report it, but the environment is ready if ML-KEM, the hybrid and ML-DSA pass.
  const required = checks.slice(0, 3);
  return { ok: required.every((c) => c.ok), runtime: `Node ${process.versions.node}, OpenSSL ${process.versions.openssl}`, checks };
}

export interface Comparison {
  /** Findings from the baseline that are gone (including ones replaced in place). */
  readonly resolved: readonly Finding[];
  /** Findings present in both scans (matched exactly, or by file and algorithm when lines shifted). */
  readonly remaining: readonly Finding[];
  /** The same line now uses a different algorithm or parameter: an upgrade in place. */
  readonly changed: ReadonlyArray<{ readonly before: Finding; readonly after: Finding }>;
  /** Cryptography at a place that had none before. */
  readonly introduced: readonly Finding[];
}

const exact = (f: Finding) => `${f.file}\0${f.line}\0${f.algorithm}\0${f.bits ?? ""}`;
const loose = (f: Finding) => `${f.file}\0${f.algorithm}\0${f.bits ?? ""}`;
const place = (f: Finding) => `${f.file}\0${f.line}`;

export function compare(before: ScanResult, after: ScanResult): Comparison {
  const unmatched = new Set(before.findings);
  const byExact = new Map(before.findings.map((f) => [exact(f), f]));
  const byPlace = new Map<string, Finding[]>();
  for (const f of before.findings) { const g = byPlace.get(place(f)); if (g) g.push(f); else byPlace.set(place(f), [f]); }
  const remaining: Finding[] = [], introduced: Finding[] = [];
  const changed: Array<{ before: Finding; after: Finding }> = [];
  const pending: Finding[] = [];
  for (const f of after.findings) {
    const same = byExact.get(exact(f));
    if (same && unmatched.has(same)) { unmatched.delete(same); remaining.push(f); }
    else pending.push(f);
  }
  for (const f of pending) {
    const atPlace = (byPlace.get(place(f)) ?? []).find((b) => unmatched.has(b));
    if (atPlace) { unmatched.delete(atPlace); changed.push({ before: atPlace, after: f }); continue; }
    const shifted = [...unmatched].find((b) => loose(b) === loose(f));
    if (shifted) { unmatched.delete(shifted); remaining.push(f); continue; }
    introduced.push(f);
  }
  const resolved = before.findings.filter((b) => unmatched.has(b) || changed.some((c) => c.before === b));
  return { resolved, remaining, changed, introduced };
}
