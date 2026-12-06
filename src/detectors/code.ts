/**
 * BASTION
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 *
 * Source-code detectors. Pattern-based and line-oriented by design: they run on any repository with no
 * build, no network and no language toolchain, which is what an air-gapped inventory needs. Each rule
 * records its confidence; a reviewer confirms medium and low ones.
 */
import { cipherId, hashId, tlsId } from "../catalog.js";
import type { Usage } from "../types.js";
import { intOption, runLineRules, strOption, type Detector, type LineRule, type RawFinding } from "./common.js";

type F = Omit<RawFinding, "line" | "snippet" | "detector">;
const code = (algorithm: string, usage: Usage, confidence: F["confidence"] = "high", extra: Partial<F> = {}): F => ({ algorithm, kind: "code", usage, confidence, ...extra });
const hash = (name: string, usage: Usage = "hashing", confidence: F["confidence"] = "high"): F | null => {
  const id = hashId(name);
  return id ? code(id, usage, confidence) : null;
};
const cipher = (name: string): F | null => {
  const id = cipherId(name);
  if (!id) return null;
  const bits = id === "aes-128" ? 128 : id === "aes-256" ? 256 : undefined;
  return code(id, "encryption", "high", bits ? { bits } : {});
};
const tls = (v: string, confidence: F["confidence"] = "high"): F | null => {
  const id = tlsId(v);
  return id ? { algorithm: id, kind: "protocol", usage: "transport", confidence } : null;
};

/** Public-key algorithm names as they appear in Node, Java, WebCrypto and friends. */
function publicKey(name: string, window: string): F | F[] | null {
  const n = name.toLowerCase().replace(/[^a-z0-9]/g, "");
  const bits = intOption(window, ["modulusLength", "modulus_length", "key_size", "keySize", "bits"]);
  const curve = strOption(window, ["namedCurve", "curve"]);
  if (n.startsWith("rsa")) {
    const usage: Usage = /oaep|encrypt/.test(n) ? "encryption" : /pss|pkcs1v15|ssa/.test(n) ? "signature" : "unknown";
    return code("rsa", usage, "high", bits ? { bits } : {});
  }
  if (n === "dsa") return code("dsa", "signature", "high", bits ? { bits } : {});
  if (n === "ec" || n === "ecdsa") return code("ecdsa", "signature", n === "ec" ? "medium" : "high", curve ? { curve } : {});
  if (n === "ecdh") return code("ecdh", "key-exchange", "high", curve ? { curve } : {});
  if (n === "dh" || n === "diffiehellman") return code("dh", "key-exchange");
  if (n === "ed25519") return code("ed25519", "signature");
  if (n === "ed448") return code("ed448", "signature");
  if (n === "x25519") return code("x25519", "key-exchange");
  if (n === "x448") return code("x448", "key-exchange");
  if (/^mlkem(512|768|1024)$/.test(n)) return code(`ml-kem-${n.slice(5)}`, "key-exchange");
  if (/^mldsa(44|65|87)$/.test(n)) return code(`ml-dsa-${n.slice(5)}`, "signature");
  if (n.startsWith("slhdsa")) return code("slh-dsa", "signature");
  return null;
}

/** "SHA256withRSA", "SHA1withECDSA", "RSA-SHA256", "MD5withRSA". */
function signatureName(name: string): F[] {
  const n = name.toLowerCase();
  const out: F[] = [];
  const h = /(md5|sha-?1(?!\d)|sha-?224|sha-?256|sha-?384|sha-?512)/.exec(n);
  if (h) { const f = hash(h[1]!, "signature"); if (f) out.push(f); }
  if (n.includes("rsa")) out.push(code("rsa", "signature"));
  else if (n.includes("ecdsa")) out.push(code("ecdsa", "signature"));
  else if (n.includes("dsa")) out.push(code("dsa", "signature"));
  else if (n.includes("ed25519")) out.push(code("ed25519", "signature"));
  return out;
}

const JWT: LineRule = {
  id: "jose-alg",
  re: /\balg(?:orithm)?s?\s*[:=]\s*\[?\s*['"](RS|PS|ES|HS)(256|384|512)['"]|\balg(?:orithm)?\s*[:=]\s*['"](none|EdDSA)['"]/,
  map: (m) => {
    if (m[3] === "none") return code("jwt-none", "signature");
    if (m[3] === "EdDSA") return code("ed25519", "signature", "medium");
    const fam = m[1]!, size = m[2]!;
    if (fam === "HS") return code("hmac", "integrity", "high", { meta: { hash: `sha${size}` } });
    return code(fam === "ES" ? "ecdsa" : "rsa", "signature", "high", { meta: { jose: `${fam}${size}` } });
  },
};

// ---------------------------------------------------------------- JavaScript / TypeScript
const JS: LineRule[] = [
  { id: "node-hash", re: /\bcreateHash\(\s*['"`]([\w-]+)['"`]/, map: (m) => hash(m[1]!) },
  { id: "node-hmac", re: /\bcreateHmac\(\s*['"`]([\w-]+)['"`]/, map: (m) => hash(m[1]!, "integrity") },
  { id: "node-cipher", re: /\bcreate(?:De)?[Cc]ipher(?:iv)?\(\s*['"`]([\w-]+)['"`]/, map: (m) => cipher(m[1]!) },
  { id: "node-keypair", re: /\bgenerateKeyPair(?:Sync)?\(\s*['"`]([\w-]+)['"`]/, map: (m, c) => publicKey(m[1]!, c.window) },
  { id: "node-ecdh", re: /\bcreateECDH\(\s*['"`]([\w-]+)['"`]/, map: (m) => code("ecdh", "key-exchange", "high", { curve: m[1]! }) },
  { id: "node-dh", re: /\bcreateDiffieHellman(?:Group)?\(/, map: () => code("dh", "key-exchange") },
  { id: "node-sign", re: /\bcreate(?:Sign|Verify)\(\s*['"`]([\w-]+)['"`]/, map: (m) => signatureName(m[1]!) },
  { id: "node-pbkdf2", re: /\bpbkdf2(?:Sync)?\(/, map: () => code("pbkdf2", "hashing", "high") },
  { id: "node-scrypt", re: /\bscrypt(?:Sync)?\(/, map: () => code("scrypt", "hashing", "medium") },
  { id: "node-pq", re: /\b(?:en|de)capsulate\(/, map: () => code("ml-kem-768", "key-exchange", "low") },
  { id: "webcrypto-alg", re: /\bname\s*:\s*['"](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519|AES-(?:GCM|CBC|CTR|KW)|HMAC|ML-KEM-(?:512|768|1024)|ML-DSA-(?:44|65|87))['"]/, map: (m, c) => {
    const n = m[1]!;
    if (n.startsWith("AES")) { const len = intOption(c.window, ["length"]); return code(len === 128 ? "aes-128" : len === 192 ? "aes-192" : len === 256 ? "aes-256" : "aes-256", "encryption", len ? "high" : "low", len ? { bits: len } : {}); }
    if (n === "HMAC") return code("hmac", "integrity", "medium");
    return publicKey(n, c.window);
  } },
  { id: "tls-min", re: /\b(?:minVersion|maxVersion)\s*:\s*['"`](TLSv1(?:\.[0-3])?|SSLv3)['"`]/, map: (m) => tls(m[1]!) },
  { id: "tls-method", re: /\bsecureProtocol\s*:\s*['"`](TLSv1_method|TLSv1_1_method|SSLv3_method|SSLv23_method)['"`]/, map: (m) => tls(m[1]!.replace(/_method$/, "").replace("_1", ".1").replace("SSLv23", "tls1.0")) },
  { id: "lib-forge", re: /\bforge\.pki\.rsa\.generateKeyPair\(\s*(?:\{\s*bits\s*:\s*)?(\d{3,5})?/, map: (m) => code("rsa", "unknown", "high", m[1] ? { bits: Number(m[1]) } : {}) },
  { id: "lib-cryptojs", re: /\bCryptoJS\.(MD5|SHA1|SHA256|SHA512|AES|DES|TripleDES|RC4|HmacSHA1|HmacMD5|HmacSHA256)\b/, map: (m) => {
    const n = m[1]!;
    if (n.startsWith("Hmac")) return hash(n.slice(4), "integrity");
    if (n === "AES") return code("aes-256", "encryption", "low");
    if (n === "DES") return code("des", "encryption");
    if (n === "TripleDES") return code("3des", "encryption");
    if (n === "RC4") return code("rc4", "encryption");
    return hash(n);
  } },
  JWT,
];

// ---------------------------------------------------------------- Python
const PY: LineRule[] = [
  { id: "hashlib", re: /\bhashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha3_256|blake2[bs])\(/, map: (m) => hash(m[1]!) },
  { id: "hashlib-new", re: /\bhashlib\.new\(\s*['"]([\w-]+)['"]/, map: (m) => hash(m[1]!) },
  { id: "hmac", re: /\bhmac\.new\([^)]*\bhashlib\.(md5|sha1|sha256|sha384|sha512)\b/, map: (m) => hash(m[1]!, "integrity") },
  { id: "pyca-hash", re: /\bhashes\.(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_256)\(/, map: (m) => hash(m[1]!) },
  { id: "pyca-cipher", re: /\balgorithms\.(TripleDES|AES|AES128|AES256|ARC4|Blowfish|ChaCha20)\(/, map: (m, c) => {
    const n = m[1]!;
    if (n.startsWith("AES")) { const ecb = /modes\.ECB/.test(c.window); return code(ecb ? "aes-ecb" : n === "AES128" ? "aes-128" : "aes-256", "encryption", n === "AES" && !ecb ? "low" : "high"); }
    return cipher(n === "TripleDES" ? "des-ede3" : n);
  } },
  { id: "pyca-rsa", re: /\brsa\.generate_private_key\(/, map: (_m, c) => code("rsa", "unknown", "high", (() => { const b = intOption(c.window, ["key_size"]); return b ? { bits: b } : {}; })()) },
  { id: "pyca-ec", re: /\bec\.generate_private_key\(\s*(?:curve\s*=\s*)?ec\.(\w+)/, map: (m) => code("ecdsa", "signature", "medium", { curve: m[1]! }) },
  { id: "pyca-ecdh", re: /\bec\.ECDH\(\)/, map: () => code("ecdh", "key-exchange") },
  { id: "pyca-dsa", re: /\bdsa\.generate_private_key\(/, map: () => code("dsa", "signature") },
  { id: "pyca-dh", re: /\bdh\.generate_parameters\(/, map: () => code("dh", "key-exchange") },
  { id: "pyca-ed25519", re: /\bEd25519PrivateKey\.generate\(/, map: () => code("ed25519", "signature") },
  { id: "pyca-x25519", re: /\bX25519PrivateKey\.generate\(/, map: () => code("x25519", "key-exchange") },
  { id: "pycryptodome-import", re: /\bfrom\s+Crypto(?:dome)?\.(Cipher|PublicKey|Hash)\s+import\s+([\w, ]+)/, map: (m) => {
    const out: F[] = [];
    for (const name of m[2]!.split(",").map((s) => s.trim())) {
      if (m[1] === "Cipher") { const f = cipher(name === "DES3" ? "des-ede3" : name === "ARC4" ? "rc4" : name); if (f && name !== "AES") out.push(f); }
      else if (m[1] === "Hash") { const f = hash(name); if (f) out.push(f); }
      else if (name === "RSA") out.push(code("rsa", "unknown", "medium"));
      else if (name === "DSA") out.push(code("dsa", "signature", "medium"));
      else if (name === "ECC") out.push(code("ecdsa", "signature", "medium"));
    }
    return out;
  } },
  { id: "pycryptodome-rsa", re: /\bRSA\.generate\(\s*(\d{3,5})/, map: (m) => code("rsa", "unknown", "high", { bits: Number(m[1]) }) },
  { id: "ssl-proto", re: /\bssl\.(PROTOCOL_TLSv1(?:_[12])?|PROTOCOL_SSLv3|PROTOCOL_SSLv2|TLSVersion\.(?:TLSv1(?:_[0-3])?|SSLv3))\b/, map: (m) => tls(m[1]!.replace(/^PROTOCOL_|^TLSVersion\./, "").replace(/_(\d)/, ".$1")) },
  JWT,
];

// ---------------------------------------------------------------- Go
const GO: LineRule[] = [
  { id: "import", re: /"crypto\/(md5|sha1|des|rc4|rsa|dsa|ecdsa|ecdh|ed25519|mlkem|sha256|sha512|sha3)"/, map: (m) => {
    const n = m[1]!;
    const map: Record<string, F> = {
      md5: code("md5", "hashing", "medium"), sha1: code("sha1", "hashing", "medium"), des: code("des", "encryption", "medium"), rc4: code("rc4", "encryption"),
      rsa: code("rsa", "unknown", "medium"), dsa: code("dsa", "signature"), ecdsa: code("ecdsa", "signature"), ecdh: code("ecdh", "key-exchange"),
      ed25519: code("ed25519", "signature"), mlkem: code("ml-kem-768", "key-exchange"), sha256: code("sha256", "hashing", "medium"), sha512: code("sha512", "hashing", "medium"), sha3: code("sha3-256", "hashing", "medium"),
    };
    return map[n] ?? null;
  } },
  { id: "rsa-keygen", re: /\brsa\.GenerateKey\(\s*[\w.]+\s*,\s*(\d{3,5})\s*\)/, map: (m) => code("rsa", "unknown", "high", { bits: Number(m[1]) }) },
  { id: "des3", re: /\bdes\.NewTripleDESCipher\(/, map: () => code("3des", "encryption") },
  { id: "tls-version", re: /\btls\.(VersionSSL30|VersionTLS10|VersionTLS11|VersionTLS12|VersionTLS13)\b/, map: (m) => tls(m[1]!) },
  { id: "tls-pq-group", re: /\btls\.X25519MLKEM768\b/, map: () => ({ algorithm: "x25519mlkem768", kind: "protocol", usage: "key-exchange", confidence: "high" }) },
];

// ---------------------------------------------------------------- Java / Kotlin / Scala
const JAVA: LineRule[] = [
  { id: "digest", re: /\bMessageDigest\.getInstance\(\s*"([\w-]+)"/, map: (m) => hash(m[1]!) },
  { id: "cipher", re: /\bCipher\.getInstance\(\s*"([\w-]+)(?:\/(\w+))?/, map: (m) => {
    const n = m[1]!.toUpperCase();
    if (n === "RSA") return code("rsa", "encryption");
    if (n === "AES" && (m[2] === "ECB" || !m[2])) return code("aes-ecb", "encryption", m[2] ? "high" : "medium");
    if (n === "AES") return code("aes-256", "encryption", "low");
    return cipher(n === "DESEDE" ? "des-ede3" : n === "ARCFOUR" ? "rc4" : n);
  } },
  { id: "keypairgen", re: /\bKeyPairGenerator\.getInstance\(\s*"([\w-]+)"/, map: (m, c) => {
    const f = publicKey(m[1]!, c.window);
    const bits = /\.initialize\(\s*(\d{3,5})/.exec(c.window);
    if (f && !Array.isArray(f) && bits && f.algorithm === "rsa") return { ...f, bits: Number(bits[1]) };
    return f;
  } },
  { id: "signature", re: /\bSignature\.getInstance\(\s*"([\w-]+)"/, map: (m) => signatureName(m[1]!) },
  { id: "keyagreement", re: /\bKeyAgreement\.getInstance\(\s*"([\w-]+)"/, map: (m) => publicKey(m[1]! === "DH" ? "dh" : m[1]!.toUpperCase() === "ECDH" ? "ecdh" : m[1]!, "") },
  { id: "sslcontext", re: /\bSSLContext\.getInstance\(\s*"(SSL|SSLv3|TLS|TLSv1|TLSv1\.1|TLSv1\.2|TLSv1\.3)"/, map: (m) => (m[1] === "TLS" ? null : tls(m[1] === "SSL" ? "SSLv3" : m[1]!)) },
  JWT,
];

// ---------------------------------------------------------------- C / C++ (OpenSSL)
const C: LineRule[] = [
  { id: "evp-md", re: /\bEVP_(md5|sha1|sha224|sha256|sha384|sha512|sha3_256)\(\)/, map: (m) => hash(m[1]!) },
  { id: "evp-cipher", re: /\bEVP_(des_ede3|des|rc4|bf|aes_128|aes_192|aes_256|chacha20_poly1305)\w*\(\)/, map: (m) => cipher(m[1]!.replace(/_/g, "-")) },
  { id: "legacy-hash", re: /\b(MD5|SHA1)\s*\(/, map: (m) => hash(m[1]!, "hashing", "medium") },
  { id: "rsa-keygen", re: /\bRSA_generate_key(?:_ex)?\(\s*\w+\s*,\s*(\d{3,5})/, map: (m) => code("rsa", "unknown", "high", { bits: Number(m[1]) }) },
  { id: "ec-curve", re: /\bNID_(X9_62_prime256v1|secp384r1|secp521r1|secp256k1)\b/, map: (m) => code("ecdsa", "unknown", "medium", { curve: m[1]! }) },
  { id: "dh", re: /\bDH_new\(\)|\bDH_generate_parameters/, map: () => code("dh", "key-exchange") },
  { id: "tls-method", re: /\b(SSLv3_method|TLSv1_method|TLSv1_1_method|SSLv2_method)\b|\b(TLS1_VERSION|TLS1_1_VERSION|SSL3_VERSION)\b/, map: (m) => {
    const v = (m[1] ?? m[2])!;
    return tls(v.startsWith("SSLv2") ? "SSLv2" : v.startsWith("SSL") ? "SSLv3" : v.startsWith("TLS1_1") || v.startsWith("TLSv1_1") ? "TLSv1.1" : "TLSv1");
  } },
];

// ---------------------------------------------------------------- C# / .NET
const CS: LineRule[] = [
  { id: "hash", re: /\b(MD5|SHA1|SHA256|SHA384|SHA512)(?:Managed|CryptoServiceProvider)?\.(?:Create|HashData)\(/, map: (m) => hash(m[1]!) },
  { id: "cipher", re: /\b(DES|TripleDES|RC2|Aes)(?:CryptoServiceProvider|Managed)?\.Create\(/, map: (m) => (m[1] === "Aes" ? code("aes-256", "encryption", "low") : m[1] === "RC2" ? code("des", "encryption", "medium") : cipher(m[1] === "TripleDES" ? "des-ede3" : "des")) },
  { id: "rsa", re: /\b(?:RSA\.Create\(\s*(\d{3,5})?|new RSACryptoServiceProvider\(\s*(\d{3,5})?)/, map: (m) => { const b = m[1] ?? m[2]; return code("rsa", "unknown", "high", b ? { bits: Number(b) } : {}); } },
  { id: "ecdsa", re: /\bECDsa\.Create\(/, map: () => code("ecdsa", "signature") },
  { id: "ecdh", re: /\bECDiffieHellman\.Create\(/, map: () => code("ecdh", "key-exchange") },
  { id: "tls", re: /\bSslProtocols\.(Ssl3|Tls|Tls11|Tls12|Tls13)\b/, map: (m) => tls({ Ssl3: "SSLv3", Tls: "TLSv1", Tls11: "TLSv1.1", Tls12: "TLSv1.2", Tls13: "TLSv1.3" }[m[1]!]!) },
];

// ---------------------------------------------------------------- Rust
const RS: LineRule[] = [
  { id: "crate-use", re: /\buse\s+(md5|sha1|des|rc4|rsa|p256|p384|k256|ed25519_dalek|x25519_dalek|ml_kem|ml_dsa|pqcrypto\w*)\b/, map: (m) => {
    const n = m[1]!;
    if (n === "md5" || n === "sha1") return hash(n);
    if (n === "des") return code("des", "encryption", "medium");
    if (n === "rc4") return code("rc4", "encryption");
    if (n === "rsa") return code("rsa", "unknown", "medium");
    if (n.startsWith("p") && /^p\d+$/.test(n) || n === "k256") return code("ecdsa", "unknown", "medium", { curve: n });
    if (n === "ed25519_dalek") return code("ed25519", "signature");
    if (n === "x25519_dalek") return code("x25519", "key-exchange");
    if (n === "ml_dsa") return code("ml-dsa-65", "signature", "medium");
    return code("ml-kem-768", "key-exchange", "medium");
  } },
  { id: "rsa-new", re: /\bRsaPrivateKey::new\(\s*&mut\s+\w+\s*,\s*(\d{3,5})/, map: (m) => code("rsa", "unknown", "high", { bits: Number(m[1]) }) },
];

const LANGS: Array<[string, RegExp, LineRule[]]> = [
  ["js", /\.(m|c)?(j|t)sx?$/, JS],
  ["python", /\.py$/, PY],
  ["go", /\.go$/, GO],
  ["java", /\.(java|kt|kts|scala)$/, JAVA],
  ["c", /\.(c|cc|cpp|cxx|h|hh|hpp)$/, C],
  ["csharp", /\.cs$/, CS],
  ["rust", /\.rs$/, RS],
];

export const codeDetectors: Detector[] = LANGS.map(([lang, ext, rules]) => ({
  name: `code/${lang}`,
  applies: (rel: string) => ext.test(rel.toLowerCase()) && !/\.min\.js$/.test(rel),
  detect: (text: string) => runLineRules(`code/${lang}`, rules, text),
}));
