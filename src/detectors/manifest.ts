/**
 * BASTION
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 *
 * Dependency manifests: which cryptographic libraries a project pulls in.
 */
import type { Detector, RawFinding } from "./common.js";

/** Library name pattern → catalogue id. Order matters: first match wins. */
const LIBS: Array<[RegExp, string]> = [
  [/^pycrypto$/i, "lib-pycrypto"],
  [/^crypto-js$/i, "lib-crypto-js"],
  [/^(@noble\/post-quantum|liboqs[\w-]*|oqs|pqcrypto[\w-]*|ml-kem|ml-dsa|mlkem[\w-]*|kyber[\w-]*|crystals-[\w-]+|github\.com\/cloudflare\/circl|github\.com\/open-quantum-safe\/[\w-]+|org\.openquantumsafe:[\w-]+)$/i, "lib-pq"],
  [/^(node-forge|node-rsa|jsrsasign|elliptic|tweetnacl|rsa|ecdsa|pycryptodomex?|golang\.org\/x\/crypto|org\.bouncycastle:bcprov[\w-]*|ring|openssl|rsa|p256|ed25519-dalek|x25519-dalek|jsonwebtoken|jose|python-jose|pyjwt)$/i, "lib-classical"],
];

function classify(name: string): string | undefined {
  for (const [re, id] of LIBS) if (re.test(name)) return id;
  return undefined;
}

function lineOf(text: string, needle: string): number {
  const i = text.indexOf(needle);
  return i < 0 ? 0 : text.slice(0, i).split("\n").length;
}

function finding(name: string, version: string | undefined, text: string, ecosystem: string): Omit<RawFinding, "detector"> | null {
  const id = classify(name);
  if (!id) return null;
  return { algorithm: id, kind: "dependency", usage: "unknown", confidence: "high", line: lineOf(text, name), snippet: `${name}${version ? `@${version}` : ""}`, meta: { library: name, ecosystem, ...(version ? { version } : {}) } };
}

function parse(rel: string, text: string): Array<Omit<RawFinding, "detector">> {
  const base = rel.split("/").pop()!.toLowerCase();
  const out: Array<Omit<RawFinding, "detector"> | null> = [];
  if (base === "package.json") {
    try {
      const pkg = JSON.parse(text) as Record<string, Record<string, string> | undefined>;
      for (const k of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
        for (const [n, v] of Object.entries(pkg[k] ?? {})) out.push(finding(n, v, text, "npm"));
      }
    } catch { /* malformed: skip */ }
  } else if (/^requirements.*\.txt$/.test(base) || base === "pipfile") {
    for (const l of text.split(/\r?\n/)) { const m = /^\s*([A-Za-z0-9_.-]+)\s*(?:[=<>~!]=?\s*([\w.*]+))?/.exec(l); if (m && !l.trim().startsWith("#")) out.push(finding(m[1]!, m[2], text, "pypi")); }
  } else if (base === "pyproject.toml") {
    for (const m of text.matchAll(/["']([A-Za-z0-9_.-]+)\s*(?:[=<>~!]=?\s*([\w.*]+))?[^"']*["']/g)) out.push(finding(m[1]!, m[2], text, "pypi"));
  } else if (base === "go.mod") {
    for (const m of text.matchAll(/^\s*(?:require\s+)?([\w.-]+\.[\w./-]+)\s+(v[\w.+-]+)/gm)) out.push(finding(m[1]!, m[2], text, "go"));
  } else if (base === "cargo.toml") {
    for (const m of text.matchAll(/^\s*([\w-]+)\s*=\s*(?:"([^"]+)"|\{[^}]*version\s*=\s*"([^"]+)")/gm)) out.push(finding(m[1]!, m[2] ?? m[3], text, "cargo"));
  } else if (base === "pom.xml") {
    for (const m of text.matchAll(/<groupId>([^<]+)<\/groupId>\s*<artifactId>([^<]+)<\/artifactId>(?:\s*<version>([^<]+)<\/version>)?/g)) out.push(finding(`${m[1]}:${m[2]}`, m[3], text, "maven"));
  } else if (/^build\.gradle(\.kts)?$/.test(base)) {
    for (const m of text.matchAll(/["']([\w.-]+):([\w.-]+):([\w.-]+)["']/g)) out.push(finding(`${m[1]}:${m[2]}`, m[3], text, "maven"));
  }
  const seen = new Set<string>();
  return out.filter((f): f is Omit<RawFinding, "detector"> => !!f && !seen.has(f.snippet) && !!seen.add(f.snippet));
}

export const manifestDetector: Detector = {
  name: "manifest",
  applies: (rel) => /(^|\/)(package\.json|requirements[^/]*\.txt|Pipfile|pyproject\.toml|go\.mod|Cargo\.toml|pom\.xml|build\.gradle(\.kts)?)$/i.test(rel),
  detect: (text, rel) => parse(rel, text).map((f) => ({ ...f, detector: "manifest" })),
};
