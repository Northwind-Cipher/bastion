/**
 * BASTION
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 *
 * Cryptographic material: X.509 certificates (PEM and DER), public and private keys, OpenSSH keys.
 * Private key bytes are never copied into a finding; the snippet is replaced with a redaction marker.
 */
import { createPrivateKey, createPublicKey, X509Certificate, type KeyObject } from "node:crypto";
import { hashId } from "../catalog.js";
import type { Detector, RawFinding } from "./common.js";

type F = Omit<RawFinding, "detector">;

// ---------------------------------------------------------------- minimal DER reader
interface Tlv { tag: number; start: number; end: number; next: number }
function tlv(b: Uint8Array, off: number): Tlv {
  const tag = b[off]!;
  let len = b[off + 1]!;
  let p = off + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error("unsupported DER length");
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | b[p + i]!;
    p += n;
  }
  if (p + len > b.length) throw new Error("truncated DER");
  return { tag, start: p, end: p + len, next: p + len };
}
function oid(b: Uint8Array, start: number, end: number): string {
  const first = b[start]!;
  const parts = [Math.floor(first / 40), first % 40];
  let v = 0;
  for (let i = start + 1; i < end; i++) {
    v = (v << 7) | (b[i]! & 0x7f);
    if (!(b[i]! & 0x80)) { parts.push(v); v = 0; }
  }
  return parts.join(".");
}
/** The certificate's outer signatureAlgorithm OID: Certificate ::= SEQUENCE { tbs, signatureAlgorithm, signature }. */
export function certSignatureOid(der: Uint8Array): string | undefined {
  try {
    const cert = tlv(der, 0);
    const tbs = tlv(der, cert.start);
    const alg = tlv(der, tbs.next);
    const o = tlv(der, alg.start);
    return o.tag === 0x06 ? oid(der, o.start, o.end) : undefined;
  } catch { return undefined; }
}

const SIG_OIDS: Record<string, { hash?: string; key: string }> = {
  "1.2.840.113549.1.1.4": { hash: "md5", key: "rsa" },
  "1.2.840.113549.1.1.5": { hash: "sha1", key: "rsa" },
  "1.2.840.113549.1.1.14": { hash: "sha224", key: "rsa" },
  "1.2.840.113549.1.1.11": { hash: "sha256", key: "rsa" },
  "1.2.840.113549.1.1.12": { hash: "sha384", key: "rsa" },
  "1.2.840.113549.1.1.13": { hash: "sha512", key: "rsa" },
  "1.2.840.113549.1.1.10": { key: "rsa" },
  "1.2.840.10045.4.1": { hash: "sha1", key: "ecdsa" },
  "1.2.840.10045.4.3.1": { hash: "sha224", key: "ecdsa" },
  "1.2.840.10045.4.3.2": { hash: "sha256", key: "ecdsa" },
  "1.2.840.10045.4.3.3": { hash: "sha384", key: "ecdsa" },
  "1.2.840.10045.4.3.4": { hash: "sha512", key: "ecdsa" },
  "1.2.840.10040.4.3": { hash: "sha1", key: "dsa" },
  "2.16.840.1.101.3.4.3.2": { hash: "sha256", key: "dsa" },
  "1.3.101.112": { key: "ed25519" },
  "1.3.101.113": { key: "ed448" },
  "2.16.840.1.101.3.4.3.17": { key: "ml-dsa-44" },
  "2.16.840.1.101.3.4.3.18": { key: "ml-dsa-65" },
  "2.16.840.1.101.3.4.3.19": { key: "ml-dsa-87" },
};

/** Describe a key object as a catalogue algorithm. */
function keyAlgorithm(k: KeyObject): { algorithm: string; bits?: number; curve?: string } | undefined {
  const t = k.asymmetricKeyType ?? "";
  const d = k.asymmetricKeyDetails ?? {};
  if (t === "rsa" || t === "rsa-pss") return { algorithm: "rsa", bits: d.modulusLength };
  if (t === "dsa") return { algorithm: "dsa", bits: d.modulusLength };
  if (t === "ec") return { algorithm: "ecdsa", curve: d.namedCurve };
  if (t === "dh") return { algorithm: "dh", bits: d.modulusLength };
  if (["ed25519", "ed448", "x25519", "x448"].includes(t)) return { algorithm: t };
  if (/^ml-(kem|dsa)-\d+$/.test(t)) return { algorithm: t };
  if (t.startsWith("slh-dsa")) return { algorithm: "slh-dsa" };
  return undefined;
}

function certFindings(cert: X509Certificate, der: Uint8Array, line: number): F[] {
  const out: F[] = [];
  const subject = cert.subject.split("\n").find((s) => s.startsWith("CN="))?.slice(3) ?? cert.subject.split("\n")[0] ?? "";
  const meta = { subject, notAfter: new Date(cert.validTo).toISOString(), ca: cert.ca };
  const snippet = `certificate CN=${subject} (valid to ${meta.notAfter.slice(0, 10)})`;
  const k = keyAlgorithm(cert.publicKey);
  if (k) out.push({ ...k, kind: "certificate", usage: "signature", confidence: "high", line, snippet, meta });
  const sig = SIG_OIDS[certSignatureOid(der) ?? ""];
  if (sig?.hash) {
    const h = hashId(sig.hash)!;
    if (h !== "sha256" && h !== "sha384" && h !== "sha512") out.push({ algorithm: h, kind: "certificate", usage: "signature", confidence: "high", line, snippet: `${snippet}: signed with ${sig.hash.toUpperCase()}`, meta });
  }
  return out;
}

const PEM = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;

function pemFindings(text: string): F[] {
  const out: F[] = [];
  let m: RegExpExecArray | null;
  PEM.lastIndex = 0;
  while ((m = PEM.exec(text)) !== null) {
    const label = m[1]!;
    const block = m[0];
    const line = text.slice(0, m.index).split("\n").length;
    try {
      if (label === "CERTIFICATE" || label === "TRUSTED CERTIFICATE") {
        const cert = new X509Certificate(block);
        out.push(...certFindings(cert, cert.raw, line));
      } else if (/PUBLIC KEY$/.test(label)) {
        const k = keyAlgorithm(createPublicKey(block));
        if (k) out.push({ ...k, kind: "key", usage: "unknown", confidence: "high", line, snippet: `-----BEGIN ${label}-----` });
      } else if (/PRIVATE KEY$/.test(label)) {
        const redacted = `-----BEGIN ${label}----- (private key material redacted)`;
        let k: ReturnType<typeof keyAlgorithm>;
        if (label === "OPENSSH PRIVATE KEY") k = opensshPrivateType(m[2]!);
        else if (label !== "ENCRYPTED PRIVATE KEY") { try { k = keyAlgorithm(createPrivateKey(block)); } catch { k = undefined; } }
        if (!k) k = label.startsWith("RSA") ? { algorithm: "rsa" } : label.startsWith("EC") ? { algorithm: "ecdsa" } : label.startsWith("DSA") ? { algorithm: "dsa" } : undefined;
        out.push({ ...(k ?? { algorithm: "rsa" }), kind: "key", usage: "unknown", confidence: k ? "high" : "low", line, snippet: redacted, meta: { privateKey: true, encrypted: label === "ENCRYPTED PRIVATE KEY" } });
      }
    } catch { /* not parseable: leave it to a human, never guess */ }
  }
  return out;
}

/** OpenSSH private keys carry the public key type in clear inside the base64 body. */
function opensshPrivateType(body: string): { algorithm: string } | undefined {
  const raw = Buffer.from(body.replace(/\s+/g, ""), "base64").toString("latin1");
  if (raw.includes("ssh-ed25519")) return { algorithm: "ed25519" };
  if (raw.includes("ssh-rsa")) return { algorithm: "rsa" };
  if (raw.includes("ecdsa-sha2-")) return { algorithm: "ecdsa" };
  if (raw.includes("ssh-dss")) return { algorithm: "dsa" };
  return undefined;
}

/** RSA modulus size from an OpenSSH public key blob: string type, mpint e, mpint n. */
export function sshRsaBits(b64: string): number | undefined {
  try {
    const b = Buffer.from(b64, "base64");
    let p = 0;
    const read = () => { const n = b.readUInt32BE(p); p += 4; const v = b.subarray(p, p + n); p += n; return v; };
    if (read().toString() !== "ssh-rsa") return undefined;
    read();
    const n = read();
    let i = 0;
    while (i < n.length && n[i] === 0) i++;
    return (n.length - i) * 8 - Math.clz32(n[i]!) + 24;
  } catch { return undefined; }
}

const SSH_PUB = /(?:^|\s)(ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|ssh-ed25519|sk-ssh-ed25519@openssh\.com)\s+(AAAA[A-Za-z0-9+/=]{20,})/;

function sshFindings(text: string): F[] {
  const out: F[] = [];
  text.split(/\r?\n/).forEach((l, i) => {
    const m = SSH_PUB.exec(l);
    if (!m) return;
    const t = m[1]!;
    const snippet = `${t} ${m[2]!.slice(0, 16)}…`;
    if (t === "ssh-rsa") { const bits = sshRsaBits(m[2]!); out.push({ algorithm: "rsa", kind: "key", usage: "signature", confidence: "high", line: i + 1, snippet, ...(bits ? { bits } : {}) }); }
    else if (t === "ssh-dss") out.push({ algorithm: "dsa", kind: "key", usage: "signature", confidence: "high", line: i + 1, snippet });
    else if (t.startsWith("ecdsa")) out.push({ algorithm: "ecdsa", kind: "key", usage: "signature", confidence: "high", line: i + 1, snippet, curve: `nistp${t.slice(-3)}` });
    else out.push({ algorithm: "ed25519", kind: "key", usage: "signature", confidence: "high", line: i + 1, snippet });
  });
  return out;
}

const DER_EXT = /\.(der|cer|crt)$/i;

export const materialDetector: Detector = {
  name: "material",
  applies: () => true,
  detect: (text, rel, bytes) => {
    const out: F[] = [];
    if (text.includes("-----BEGIN ")) out.push(...pemFindings(text));
    if (/(^|\/)(authorized_keys|known_hosts)$|\.pub$/i.test(rel)) out.push(...sshFindings(text));
    if (DER_EXT.test(rel) && !text.includes("-----BEGIN ") && bytes[0] === 0x30) {
      try { const cert = new X509Certificate(Buffer.from(bytes)); out.push(...certFindings(cert, bytes, 0)); } catch { /* not a certificate */ }
    }
    return out.map((f) => ({ ...f, detector: `material:${f.kind}` }));
  },
};
