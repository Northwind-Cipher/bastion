/**
 * BASTION
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 * bastion-ignore-file: this file names algorithms, it does not use them.
 *
 * The algorithm catalogue. Statuses follow NIST SP 800-131A Rev. 2, NIST IR 8547 (initial public draft,
 * transition to post-quantum standards) and FIPS 203/204/205. They are engineering guidance, not a
 * certification: an organisation's own policy decides what it retires and when.
 */
import type { AlgorithmInfo } from "./types.js";

const A = (a: AlgorithmInfo): AlgorithmInfo => a;
const HYBRID_KEX = "Hybrid X25519 + ML-KEM-768 (X25519MLKEM768 in TLS 1.3), then ML-KEM-768 alone";
const PQ_SIG = "ML-DSA-65 (FIPS 204), hybrid with the current scheme during transition; SLH-DSA (FIPS 205) for long-lived roots";

export const CATALOG: Readonly<Record<string, AlgorithmInfo>> = Object.fromEntries([
  // ---- hashes
  A({ id: "md5", name: "MD5", family: "MD", primitive: "hash", classical: "broken", quantum: "n/a", nistLevel: 0, replacement: "SHA-256", oid: "1.2.840.113549.2.5", note: "Practical collisions since 2004. Never for signatures, certificates or integrity." }),
  A({ id: "sha1", name: "SHA-1", family: "SHA", primitive: "hash", classical: "broken", quantum: "n/a", nistLevel: 0, replacement: "SHA-256", oid: "1.3.14.3.2.26", note: "Chosen-prefix collisions (SHAttered, 2017; Shambles, 2020). Disallowed for digital signatures." }),
  A({ id: "ripemd160", name: "RIPEMD-160", family: "RIPEMD", primitive: "hash", classical: "deprecated", quantum: "n/a", nistLevel: 0, replacement: "SHA-256", note: "Not approved by NIST; 80-bit collision resistance." }),
  A({ id: "sha224", name: "SHA-224", family: "SHA-2", primitive: "hash", classical: "acceptable", quantum: "weakened", nistLevel: 1, replacement: "SHA-256 or SHA-384", note: "112-bit collision resistance; scheduled for retirement in NIST IR 8547 draft." }),
  A({ id: "sha256", name: "SHA-256", family: "SHA-2", primitive: "hash", classical: "strong", quantum: "resistant", nistLevel: 2, oid: "2.16.840.1.101.3.4.2.1", note: "Approved. Adequate against known quantum attacks for collision resistance." }),
  A({ id: "sha384", name: "SHA-384", family: "SHA-2", primitive: "hash", classical: "strong", quantum: "resistant", nistLevel: 4, oid: "2.16.840.1.101.3.4.2.2", note: "Approved." }),
  A({ id: "sha512", name: "SHA-512", family: "SHA-2", primitive: "hash", classical: "strong", quantum: "resistant", nistLevel: 5, oid: "2.16.840.1.101.3.4.2.3", note: "Approved." }),
  A({ id: "sha3-256", name: "SHA3-256", family: "SHA-3", primitive: "hash", classical: "strong", quantum: "resistant", nistLevel: 2, oid: "2.16.840.1.101.3.4.2.8", note: "Approved (FIPS 202)." }),
  A({ id: "blake2", name: "BLAKE2", family: "BLAKE", primitive: "hash", classical: "strong", quantum: "resistant", nistLevel: 2, note: "Not NIST-approved, cryptographically sound." }),
  // ---- symmetric
  A({ id: "des", name: "DES", family: "DES", primitive: "block-cipher", classical: "broken", quantum: "vulnerable", nistLevel: 0, replacement: "AES-256-GCM", note: "56-bit key; exhaustively searchable since 1998." }),
  A({ id: "3des", name: "Triple DES", family: "DES", primitive: "block-cipher", classical: "deprecated", quantum: "weakened", nistLevel: 0, replacement: "AES-256-GCM", note: "64-bit block (Sweet32). Disallowed for encryption after 2023 (SP 800-131A Rev. 2)." }),
  A({ id: "rc4", name: "RC4", family: "RC4", primitive: "stream-cipher", classical: "broken", quantum: "n/a", nistLevel: 0, replacement: "AES-256-GCM or ChaCha20-Poly1305", note: "Keystream biases; prohibited in TLS (RFC 7465)." }),
  A({ id: "blowfish", name: "Blowfish", family: "Blowfish", primitive: "block-cipher", classical: "deprecated", quantum: "weakened", nistLevel: 0, replacement: "AES-256-GCM", note: "64-bit block." }),
  A({ id: "aes-128", name: "AES-128", family: "AES", primitive: "block-cipher", classical: "strong", quantum: "weakened", nistLevel: 1, replacement: "AES-256 for data that must stay confidential for decades", note: "Grover's algorithm gives a quadratic speed-up; still category 1." }),
  A({ id: "aes-192", name: "AES-192", family: "AES", primitive: "block-cipher", classical: "strong", quantum: "resistant", nistLevel: 3, note: "Approved." }),
  A({ id: "aes-256", name: "AES-256", family: "AES", primitive: "block-cipher", classical: "strong", quantum: "resistant", nistLevel: 5, note: "Approved. The recommended symmetric choice for long-lived data." }),
  A({ id: "aes-ecb", name: "AES in ECB mode", family: "AES", primitive: "block-cipher", classical: "broken", quantum: "n/a", nistLevel: 0, replacement: "AES-256-GCM", note: "ECB leaks plaintext structure regardless of key size." }),
  A({ id: "chacha20-poly1305", name: "ChaCha20-Poly1305", family: "ChaCha", primitive: "ae", classical: "strong", quantum: "resistant", nistLevel: 5, note: "256-bit key AEAD (RFC 8439)." }),
  A({ id: "hmac", name: "HMAC", family: "HMAC", primitive: "mac", classical: "strong", quantum: "resistant", nistLevel: 2, note: "Strength follows the hash; HMAC with a 256-bit key is adequate." }),
  // ---- KDFs and password hashing
  A({ id: "pbkdf2", name: "PBKDF2", family: "PBKDF", primitive: "kdf", classical: "acceptable", quantum: "resistant", nistLevel: 1, note: "Use a high iteration count with SHA-256 or better." }),
  A({ id: "bcrypt", name: "bcrypt", family: "bcrypt", primitive: "kdf", classical: "acceptable", quantum: "resistant", nistLevel: 1, note: "Password hashing." }),
  A({ id: "scrypt", name: "scrypt", family: "scrypt", primitive: "kdf", classical: "strong", quantum: "resistant", nistLevel: 1, note: "Memory-hard password hashing." }),
  A({ id: "argon2", name: "Argon2", family: "Argon2", primitive: "kdf", classical: "strong", quantum: "resistant", nistLevel: 1, note: "Memory-hard password hashing (RFC 9106)." }),
  // ---- public key, quantum-vulnerable
  A({ id: "rsa", name: "RSA", family: "RSA", primitive: "pke", classical: "acceptable", quantum: "vulnerable", nistLevel: 0, replacement: `${HYBRID_KEX} for encryption and key transport; ${PQ_SIG} for signatures`, oid: "1.2.840.113549.1.1.1", note: "Broken by Shor's algorithm. Below 2048 bits it is classically weak too; NIST IR 8547 draft deprecates 112-bit strength after 2030 and disallows after 2035." }),
  A({ id: "dsa", name: "DSA", family: "DSA", primitive: "signature", classical: "deprecated", quantum: "vulnerable", nistLevel: 0, replacement: PQ_SIG, oid: "1.2.840.10040.4.1", note: "Removed from FIPS 186-5 for signature generation." }),
  A({ id: "dh", name: "Finite-field Diffie-Hellman", family: "DH", primitive: "key-agree", classical: "acceptable", quantum: "vulnerable", nistLevel: 0, replacement: HYBRID_KEX, note: "Broken by Shor's algorithm. Recorded traffic can be decrypted later (harvest now, decrypt later)." }),
  A({ id: "ecdh", name: "ECDH", family: "ECC", primitive: "key-agree", classical: "strong", quantum: "vulnerable", nistLevel: 0, replacement: HYBRID_KEX, note: "Broken by Shor's algorithm; key exchange is the first thing to migrate because of harvest-now-decrypt-later." }),
  A({ id: "x25519", name: "X25519", family: "ECC", primitive: "key-agree", classical: "strong", quantum: "vulnerable", nistLevel: 0, replacement: HYBRID_KEX, note: "Keep it, but only inside a hybrid with ML-KEM." }),
  A({ id: "x448", name: "X448", family: "ECC", primitive: "key-agree", classical: "strong", quantum: "vulnerable", nistLevel: 0, replacement: HYBRID_KEX, note: "Keep it, but only inside a hybrid with ML-KEM." }),
  A({ id: "ecdsa", name: "ECDSA", family: "ECC", primitive: "signature", classical: "strong", quantum: "vulnerable", nistLevel: 0, replacement: PQ_SIG, oid: "1.2.840.10045.2.1", note: "Broken by Shor's algorithm. Signatures can be forged once a quantum computer exists; past signatures stay valid only if verified against a trusted timestamp." }),
  A({ id: "ed25519", name: "Ed25519", family: "EdDSA", primitive: "signature", classical: "strong", quantum: "vulnerable", nistLevel: 0, replacement: PQ_SIG, oid: "1.3.101.112", note: "Broken by Shor's algorithm." }),
  A({ id: "ed448", name: "Ed448", family: "EdDSA", primitive: "signature", classical: "strong", quantum: "vulnerable", nistLevel: 0, replacement: PQ_SIG, oid: "1.3.101.113", note: "Broken by Shor's algorithm." }),
  // ---- post-quantum
  A({ id: "ml-kem-512", name: "ML-KEM-512", family: "ML-KEM", primitive: "kem", classical: "strong", quantum: "resistant", nistLevel: 1, note: "FIPS 203." }),
  A({ id: "ml-kem-768", name: "ML-KEM-768", family: "ML-KEM", primitive: "kem", classical: "strong", quantum: "resistant", nistLevel: 3, oid: "2.16.840.1.101.3.4.4.2", note: "FIPS 203. The default post-quantum KEM." }),
  A({ id: "ml-kem-1024", name: "ML-KEM-1024", family: "ML-KEM", primitive: "kem", classical: "strong", quantum: "resistant", nistLevel: 5, note: "FIPS 203." }),
  A({ id: "x25519mlkem768", name: "X25519MLKEM768 (hybrid)", family: "Hybrid", primitive: "kem", classical: "strong", quantum: "resistant", nistLevel: 3, note: "Hybrid key exchange: secure if either component holds." }),
  A({ id: "ml-dsa-44", name: "ML-DSA-44", family: "ML-DSA", primitive: "signature", classical: "strong", quantum: "resistant", nistLevel: 2, note: "FIPS 204." }),
  A({ id: "ml-dsa-65", name: "ML-DSA-65", family: "ML-DSA", primitive: "signature", classical: "strong", quantum: "resistant", nistLevel: 3, oid: "2.16.840.1.101.3.4.3.18", note: "FIPS 204. The default post-quantum signature." }),
  A({ id: "ml-dsa-87", name: "ML-DSA-87", family: "ML-DSA", primitive: "signature", classical: "strong", quantum: "resistant", nistLevel: 5, note: "FIPS 204." }),
  A({ id: "slh-dsa", name: "SLH-DSA", family: "SLH-DSA", primitive: "signature", classical: "strong", quantum: "resistant", nistLevel: 1, note: "FIPS 205, stateless hash-based. Large signatures; suits long-lived roots and firmware." }),
  // ---- protocols
  A({ id: "ssl2", name: "SSL 2.0", family: "TLS", primitive: "protocol", classical: "broken", quantum: "vulnerable", nistLevel: 0, replacement: "TLS 1.3", note: "Prohibited (RFC 6176)." }),
  A({ id: "ssl3", name: "SSL 3.0", family: "TLS", primitive: "protocol", classical: "broken", quantum: "vulnerable", nistLevel: 0, replacement: "TLS 1.3", note: "POODLE; prohibited (RFC 7568)." }),
  A({ id: "tls1.0", name: "TLS 1.0", family: "TLS", primitive: "protocol", classical: "deprecated", quantum: "vulnerable", nistLevel: 0, replacement: "TLS 1.3", note: "Deprecated (RFC 8996)." }),
  A({ id: "tls1.1", name: "TLS 1.1", family: "TLS", primitive: "protocol", classical: "deprecated", quantum: "vulnerable", nistLevel: 0, replacement: "TLS 1.3", note: "Deprecated (RFC 8996)." }),
  A({ id: "tls1.2", name: "TLS 1.2", family: "TLS", primitive: "protocol", classical: "acceptable", quantum: "vulnerable", nistLevel: 0, replacement: "TLS 1.3 with the X25519MLKEM768 group", note: "Acceptable with AEAD suites, but post-quantum key exchange needs TLS 1.3." }),
  A({ id: "tls1.3", name: "TLS 1.3", family: "TLS", primitive: "protocol", classical: "strong", quantum: "vulnerable", nistLevel: 0, replacement: "Enable the X25519MLKEM768 group", note: "Quantum-safe only when a hybrid post-quantum group is negotiated." }),
  A({ id: "ssh-weak-kex", name: "SSH legacy key exchange", family: "SSH", primitive: "protocol", classical: "deprecated", quantum: "vulnerable", nistLevel: 0, replacement: "mlkem768x25519-sha256 or sntrup761x25519-sha512", note: "diffie-hellman-group1/14-sha1 and similar." }),
  A({ id: "ssh-pq-kex", name: "SSH post-quantum hybrid key exchange", family: "SSH", primitive: "protocol", classical: "strong", quantum: "resistant", nistLevel: 3, note: "mlkem768x25519-sha256 / sntrup761x25519-sha512." }),
  A({ id: "jwt-none", name: "JWT alg \"none\"", family: "JOSE", primitive: "signature", classical: "broken", quantum: "n/a", nistLevel: 0, replacement: "A signed algorithm; ML-DSA once JOSE registrations are final", note: "Unsigned tokens accepted as valid." }),
  // ---- libraries
  A({ id: "lib-pycrypto", name: "PyCrypto", family: "library", primitive: "library", classical: "broken", quantum: "vulnerable", nistLevel: 0, replacement: "pyca/cryptography", note: "Unmaintained since 2013 with known vulnerabilities (e.g. CVE-2013-7459)." }),
  A({ id: "lib-crypto-js", name: "crypto-js", family: "library", primitive: "library", classical: "deprecated", quantum: "n/a", nistLevel: 0, replacement: "Node's crypto module or Web Crypto", note: "Discontinued by its maintainer in 2023." }),
  A({ id: "lib-classical", name: "Classical-only crypto library", family: "library", primitive: "library", classical: "acceptable", quantum: "vulnerable", nistLevel: 0, replacement: "A library with ML-KEM and ML-DSA support", note: "Provides RSA/ECC only; plan its replacement or a post-quantum companion." }),
  A({ id: "lib-pq", name: "Post-quantum capable crypto library", family: "library", primitive: "library", classical: "strong", quantum: "resistant", nistLevel: 3, note: "Provides ML-KEM / ML-DSA." }),
].map((a) => [a.id, a]));

export function algorithm(id: string): AlgorithmInfo {
  const a = CATALOG[id];
  if (!a) throw new Error(`unknown algorithm id: ${id}`);
  return a;
}

/** Normalise the many spellings found in code (e.g. "SHA-1", "sha1", "SHA1withRSA") to a catalogue id for hashes. */
export function hashId(name: string): string | undefined {
  const n = name.toLowerCase().replace(/[^a-z0-9]/g, "");
  if (n === "md5") return "md5";
  if (n === "sha1" || n === "sha") return "sha1";
  if (n === "sha224") return "sha224";
  if (n === "sha256") return "sha256";
  if (n === "sha384") return "sha384";
  if (n === "sha512") return "sha512";
  if (n.startsWith("sha3")) return "sha3-256";
  if (n.startsWith("ripemd")) return "ripemd160";
  if (n.startsWith("blake2")) return "blake2";
  return undefined;
}

/** Map an OpenSSL / Node cipher name ("aes-128-cbc", "des-ede3", "rc4", "bf-cbc") to a catalogue id. */
export function cipherId(name: string): string | undefined {
  const n = name.toLowerCase();
  if (/(^|-)ecb$/.test(n) && n.startsWith("aes")) return "aes-ecb";
  if (n.startsWith("aes-128") || n.startsWith("aes128") || n.startsWith("id-aes128")) return "aes-128";
  if (n.startsWith("aes-192") || n.startsWith("aes192")) return "aes-192";
  if (n.startsWith("aes-256") || n.startsWith("aes256") || n.startsWith("id-aes256")) return "aes-256";
  if (n.startsWith("des-ede3") || n.startsWith("des3") || n === "desede" || n.startsWith("tripledes")) return "3des";
  if (n.startsWith("des")) return "des";
  if (n.startsWith("rc4") || n === "arc4" || n === "arcfour") return "rc4";
  if (n.startsWith("bf") || n.startsWith("blowfish")) return "blowfish";
  if (n.startsWith("chacha20")) return "chacha20-poly1305";
  return undefined;
}

/** Map a TLS version spelling to a catalogue id. */
export function tlsId(v: string): string | undefined {
  const n = v.toLowerCase().replace(/[\s_]/g, "").replace(/^tlsv/, "tls").replace(/^tls(?!\d)/, "tls");
  if (/^sslv?2/.test(n)) return "ssl2";
  if (/^sslv?3/.test(n) || n === "versionssl30") return "ssl3";
  if (/^(tls1(\.0)?|tls10|1\.0|tls1method|versiontls10)$/.test(n) || n === "tlsv1") return "tls1.0";
  if (/^(tls1\.1|tls11|1\.1|versiontls11)$/.test(n)) return "tls1.1";
  if (/^(tls1\.2|tls12|1\.2|versiontls12)$/.test(n)) return "tls1.2";
  if (/^(tls1\.3|tls13|1\.3|versiontls13)$/.test(n)) return "tls1.3";
  return undefined;
}
