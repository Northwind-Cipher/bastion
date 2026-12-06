/**
 * BASTION
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 *
 * Configuration detectors: web servers, OpenSSL, SSH, and generic YAML/JSON/TOML/INI/.env settings.
 */
import { cipherId, hashId, tlsId } from "../catalog.js";
import { runLineRules, type Detector, type LineRule, type RawFinding } from "./common.js";

type F = Omit<RawFinding, "line" | "snippet" | "detector">;
const proto = (v: string, confidence: F["confidence"] = "high"): F | null => {
  const id = tlsId(v);
  return id ? { algorithm: id, kind: "protocol", usage: "transport", confidence } : null;
};
const cfg = (algorithm: string, usage: F["usage"], confidence: F["confidence"] = "high", extra: Partial<F> = {}): F => ({ algorithm, kind: "config", usage, confidence, ...extra });

/** Protocol lists: `ssl_protocols TLSv1 TLSv1.2;`, `SSLProtocol all -SSLv3 +TLSv1.2`. */
function protocolList(list: string): F[] {
  const out: F[] = [];
  for (const raw of list.split(/[\s,;:]+/).filter(Boolean)) {
    if (raw.startsWith("-") || raw.startsWith("!")) continue;
    const tok = raw.replace(/^\+/, "").replace(/["']/g, "");
    if (tok.toLowerCase() === "all") { out.push({ algorithm: "tls1.0", kind: "protocol", usage: "transport", confidence: "medium", meta: { note: "\"all\" enables TLS 1.0 and 1.1 on older servers" } }); continue; }
    const f = proto(tok);
    if (f) out.push(f);
  }
  return out;
}

/** OpenSSL cipher strings: report weak suites that are enabled (not prefixed with ! or -). */
function cipherList(list: string): F[] {
  const seen = new Set<string>();
  const out: F[] = [];
  for (const raw of list.split(/[\s:,;'"]+/).filter(Boolean)) {
    if (/^[!-]/.test(raw)) continue;
    const t = raw.toUpperCase();
    const hit = /RC4/.test(t) ? "rc4" : /(3DES|DES-CBC3|DES-EDE3)/.test(t) ? "3des" : /(^|-)DES(-|$)/.test(t) ? "des" : /(^|-)MD5$/.test(t) ? "md5" : /(NULL|EXPORT|ANULL|ENULL)/.test(t) ? "ssl3" : undefined;
    if (hit && !seen.has(hit)) { seen.add(hit); out.push(cfg(hit, hit === "md5" ? "integrity" : hit === "ssl3" ? "transport" : "encryption", "high", hit === "ssl3" ? { meta: { suite: raw } } : {})); }
  }
  return out;
}

/** Key-exchange groups: `ssl_ecdh_curve X25519MLKEM768:X25519`, `Groups = ...`, `ecdhCurve: 'P-256'`. */
function groupList(list: string): F[] {
  const out: F[] = [];
  for (const raw of list.split(/[\s:,;'"]+/).filter(Boolean)) {
    const t = raw.toLowerCase();
    if (t === "x25519mlkem768" || t === "secp256r1mlkem768" || t === "secp384r1mlkem1024") out.push(cfg("x25519mlkem768", "key-exchange"));
    else if (t === "mlkem768" || t === "mlkem1024" || t === "mlkem512") out.push(cfg(`ml-kem-${t.slice(5)}`, "key-exchange"));
    else if (t === "x25519") out.push(cfg("x25519", "key-exchange"));
    else if (t === "x448") out.push(cfg("x448", "key-exchange"));
    else if (/^(prime256v1|secp256r1|secp384r1|secp521r1|p-256|p-384|p-521)$/.test(t)) out.push(cfg("ecdh", "key-exchange", "high", { curve: raw }));
  }
  return out;
}

const SERVER: LineRule[] = [
  { id: "protocols", re: /^\s*(?:ssl_protocols|SSLProtocol|ssl-protocols|proxy_ssl_protocols)\s*[:=]?\s*(.+?);?\s*$/i, map: (m) => protocolList(m[1]!) },
  { id: "ciphers", re: /^\s*(?:ssl_ciphers|SSLCipherSuite|ssl-ciphers|CipherString|ciphersuites)\s*[:=]?\s*(.+?);?\s*$/i, map: (m) => cipherList(m[1]!) },
  { id: "groups", re: /^\s*(?:ssl_ecdh_curve|SSLOpenSSLConfCmd\s+(?:Curves|Groups)|Groups|Curves|ecdh-curve)\s*[:=]?\s*(.+?);?\s*$/i, map: (m) => groupList(m[1]!) },
  { id: "min-protocol", re: /^\s*(?:MinProtocol|ssl_min_protocol_version)\s*=\s*['"]?([\w.]+)/i, map: (m) => proto(m[1]!) },
  { id: "default-md", re: /^\s*default_md\s*=\s*(\w+)/, map: (m) => { const id = hashId(m[1]!); return id ? cfg(id, "signature") : null; } },
  { id: "default-bits", re: /^\s*default_bits\s*=\s*(\d{3,5})/, map: (m) => cfg("rsa", "signature", "high", { bits: Number(m[1]) }) },
];

const SSH: LineRule[] = [
  { id: "kex", re: /^\s*KexAlgorithms\s+(.+)$/i, map: (m) => {
    const out: F[] = [];
    for (const raw of m[1]!.split(",").map((s) => s.trim().replace(/^[+-^]/, ""))) {
      if (/^(mlkem768x25519|sntrup761x25519)/.test(raw)) out.push(cfg("ssh-pq-kex", "key-exchange"));
      else if (/sha1$/.test(raw) || /group1-|group14-sha1/.test(raw)) out.push(cfg("ssh-weak-kex", "key-exchange", "high", { meta: { kex: raw } }));
      else if (raw.startsWith("curve25519")) out.push(cfg("x25519", "key-exchange"));
      else if (raw.startsWith("ecdh-sha2-")) out.push(cfg("ecdh", "key-exchange", "high", { curve: raw.slice(10) }));
      else if (raw.startsWith("diffie-hellman")) out.push(cfg("dh", "key-exchange"));
    }
    return out;
  } },
  { id: "hostkeys", re: /^\s*(?:HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms)\s+(.+)$/i, map: (m) => {
    const out: F[] = [];
    for (const raw of m[1]!.split(",").map((s) => s.trim().replace(/^[+-^]/, ""))) {
      if (raw === "ssh-rsa") out.push(cfg("sha1", "signature", "high", { meta: { note: "ssh-rsa signs with SHA-1" } }));
      else if (raw === "ssh-dss") out.push(cfg("dsa", "signature"));
      else if (raw.startsWith("rsa-sha2")) out.push(cfg("rsa", "signature"));
      else if (raw.startsWith("ecdsa-sha2")) out.push(cfg("ecdsa", "signature"));
      else if (raw.includes("ed25519")) out.push(cfg("ed25519", "signature"));
    }
    return out;
  } },
  { id: "ciphers", re: /^\s*Ciphers\s+(.+)$/i, map: (m) => m[1]!.split(",").map((s) => s.trim()).flatMap((c) => (c.startsWith("3des") ? [cfg("3des", "encryption")] : c.startsWith("arcfour") ? [cfg("rc4", "encryption")] : c.startsWith("blowfish") ? [cfg("blowfish", "encryption")] : [])) },
  { id: "macs", re: /^\s*MACs\s+(.+)$/i, map: (m) => m[1]!.split(",").map((s) => s.trim()).flatMap((c) => (/^hmac-md5/.test(c) ? [cfg("md5", "integrity")] : /^hmac-sha1/.test(c) ? [cfg("sha1", "integrity")] : [])) },
];

const GENERIC: LineRule[] = [
  { id: "tls-setting", re: /\b(?:ssl[_-]?protocols?|min(?:imum)?[_-]?(?:tls[_-]?|ssl[_-]?)?(?:protocol[_-]?)?version|tls[_-]?min[_-]?version|MinimumTlsVersion|minTLSVersion)["']?\s*[:=]\s*["']?(TLSv?1(?:[._][0-3])?|SSLv3|1\.[0-3])\b/i, map: (m) => proto(m[1]!.replace("_", ".")) },
  { id: "hash-setting", re: /\b(?:signature|sig|hash|digest|checksum)[_-]?(?:algorithm|alg|algo)["']?\s*[:=]\s*["']?(md5|sha-?1|sha-?224|sha-?256|sha-?384|sha-?512)\b/i, map: (m) => { const id = hashId(m[1]!); return id ? cfg(id, "hashing", "medium") : null; } },
  { id: "cipher-setting", re: /\b(?:cipher|encryption)[_-]?(?:algorithm|alg|algo|mode)?["']?\s*[:=]\s*["']?(des-ede3[\w-]*|des[\w-]*|rc4|aes-128-[\w]+|aes-256-[\w]+|3des|blowfish)\b/i, map: (m) => { const id = cipherId(m[1]!.toLowerCase() === "3des" ? "des-ede3" : m[1]!); return id ? cfg(id, "encryption", "medium") : null; } },
  { id: "key-size", re: /\b(?:rsa[_-]?)?key[_-]?(?:size|length|bits)["']?\s*[:=]\s*["']?(512|768|1024|2048|3072|4096)\b/i, map: (m, c) => (/rsa/i.test(c.line) ? cfg("rsa", "unknown", "medium", { bits: Number(m[1]) }) : null) },
];

const isServerConf = (rel: string) => /(^|\/)(nginx|httpd|apache2?|ssl|haproxy|openssl)[^/]*\.(conf|cnf|cfg)$|\.(conf|cnf)$|(^|\/)(sites-(available|enabled)|conf\.d)\//i.test(rel);
const isSsh = (rel: string) => /(^|\/)(sshd?_config|ssh_config)(\.d\/.*)?$|(^|\/)\.ssh\/config$/i.test(rel);
const isGenericConfig = (rel: string) => /\.(ya?ml|json|toml|ini|properties|env|xml|tf|hcl)$|(^|\/)\.env(\.\w+)?$|(^|\/)Dockerfile$/i.test(rel) && !/(^|\/)(package-lock|yarn\.lock|pnpm-lock|composer\.lock)/.test(rel);

export const configDetectors: Detector[] = [
  { name: "config/server", applies: isServerConf, detect: (t) => runLineRules("config/server", SERVER, t) },
  { name: "config/ssh", applies: isSsh, detect: (t) => runLineRules("config/ssh", SSH, t) },
  { name: "config/generic", applies: (rel) => isGenericConfig(rel) || isServerConf(rel), detect: (t) => runLineRules("config/generic", GENERIC, t) },
];
