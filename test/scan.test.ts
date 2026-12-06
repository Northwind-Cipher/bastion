import "reflect-metadata";
import assert from "node:assert/strict";
import { generateKeyPairSync, webcrypto } from "node:crypto";
import { test } from "node:test";
import * as x509 from "@peculiar/x509";
import { scan, sshRsaBits, certSignatureOid, globToRegExp } from "../src/index.js";
import { LEGACY_APP, project } from "./helpers.js";

const has = (r: ReturnType<typeof scan>, algorithm: string, file: string, extra: (f: (typeof r.findings)[number]) => boolean = () => true) =>
  r.findings.some((f) => f.algorithm === algorithm && f.file === file && extra(f));

test("finds cryptography across languages, configs and manifests", () => {
  const r = scan(project(LEGACY_APP));
  // JavaScript / TypeScript
  assert.ok(has(r, "md5", "src/auth.ts"), "createHash md5");
  assert.ok(has(r, "sha256", "src/auth.ts"), "createHash sha256");
  assert.ok(has(r, "rsa", "src/auth.ts", (f) => f.bits === 1024), "RSA modulusLength read from the option object on a later line");
  assert.ok(has(r, "ecdh", "src/auth.ts", (f) => f.curve === "prime256v1"));
  assert.ok(has(r, "3des", "src/auth.ts"));
  assert.ok(has(r, "tls1.0", "src/auth.ts"));
  assert.ok(has(r, "rsa", "src/auth.ts", (f) => f.meta?.jose === "RS256"), "JOSE RS256");
  // Python
  assert.ok(has(r, "sha1", "app/legacy.py"));
  assert.ok(has(r, "rsa", "app/legacy.py", (f) => f.bits === 2048));
  assert.ok(has(r, "ecdsa", "app/legacy.py", (f) => f.curve === "SECP256R1"));
  // Go
  assert.ok(has(r, "rsa", "svc/main.go", (f) => f.bits === 2048));
  assert.ok(has(r, "tls1.0", "svc/main.go"));
  assert.ok(has(r, "x25519mlkem768", "svc/main.go"), "post-quantum hybrid group recognised");
  // Java
  assert.ok(has(r, "sha1", "java/Sign.java"));
  assert.ok(has(r, "ecdsa", "java/Sign.java"));
  assert.ok(has(r, "aes-ecb", "java/Sign.java"));
  // nginx / ssh / yaml
  assert.ok(has(r, "tls1.0", "deploy/nginx.conf") && has(r, "tls1.1", "deploy/nginx.conf") && has(r, "tls1.2", "deploy/nginx.conf"));
  assert.ok(has(r, "rc4", "deploy/nginx.conf"), "enabled RC4 suite");
  assert.ok(has(r, "x25519mlkem768", "deploy/nginx.conf"));
  assert.ok(has(r, "ssh-pq-kex", "deploy/sshd_config") && has(r, "ssh-weak-kex", "deploy/sshd_config"));
  assert.ok(has(r, "sha1", "deploy/sshd_config", (f) => f.usage === "signature"), "ssh-rsa signs with SHA-1");
  assert.ok(has(r, "tls1.1", "config/app.yaml") && has(r, "sha1", "config/app.yaml"));
  // manifests
  assert.ok(has(r, "lib-crypto-js", "package.json") && has(r, "lib-pq", "package.json") && has(r, "lib-classical", "package.json"));
  assert.ok(has(r, "lib-pycrypto", "requirements.txt"));
  // prose is not code
  assert.equal(r.findings.filter((f) => f.file === "README.md").length, 0);
  // stable ids
  assert.deepEqual(scan(r.root).findings.map((f) => f.id), r.findings.map((f) => f.id));
});

test("excluded cipher suites and directories are not reported", () => {
  const r = scan(project({
    "nginx.conf": "ssl_ciphers HIGH:!RC4:!3DES:-MD5;\n",
    "node_modules/x/index.js": 'createHash("md5")',
    "dist/app.js": 'createHash("md5")',
    "skip/me.js": 'createHash("md5")',
    ".bastionignore": "skip/**\n",
  }));
  assert.equal(r.findings.length, 0, JSON.stringify(r.findings));
});

test("certificates: key type, size, and the signature hash from the DER", async () => {
  x509.cryptoProvider.set(webcrypto as unknown as Crypto);
  const rsaAlg = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-1", publicExponent: new Uint8Array([1, 0, 1]), modulusLength: 2048 };
  const rsaKeys = await webcrypto.subtle.generateKey(rsaAlg, true, ["sign", "verify"]) as CryptoKeyPair;
  const legacy = await x509.X509CertificateGenerator.createSelfSigned({ serialNumber: "01", name: "CN=legacy.halcyon.test", notBefore: new Date("2024-01-01"), notAfter: new Date("2040-01-01"), signingAlgorithm: rsaAlg, keys: rsaKeys });
  const ecAlg = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };
  const ecKeys = await webcrypto.subtle.generateKey(ecAlg, true, ["sign", "verify"]) as CryptoKeyPair;
  const modern = await x509.X509CertificateGenerator.createSelfSigned({ serialNumber: "02", name: "CN=api.halcyon.test", notBefore: new Date("2025-01-01"), notAfter: new Date("2027-01-01"), signingAlgorithm: ecAlg, keys: ecKeys });

  assert.equal(certSignatureOid(new Uint8Array(legacy.rawData)), "1.2.840.113549.1.1.5");
  const root = project({ "certs/legacy.crt": legacy.toString("pem"), "certs/api.der": "" });
  const { writeFileSync } = await import("node:fs");
  writeFileSync(`${root}/certs/api.der`, Buffer.from(modern.rawData));
  const r = scan(root);
  assert.ok(has(r, "rsa", "certs/legacy.crt", (f) => f.kind === "certificate" && f.bits === 2048 && f.meta?.subject === "legacy.halcyon.test"));
  assert.ok(has(r, "sha1", "certs/legacy.crt", (f) => f.usage === "signature"), "SHA-1 signature hash read from the certificate");
  assert.ok(has(r, "ecdsa", "certs/api.der", (f) => f.kind === "certificate" && f.curve === "prime256v1"), "binary DER certificate");
  assert.ok(!has(r, "sha256", "certs/api.der"), "SHA-256 signatures are not reported as a separate finding");
});

test("keys: private keys are detected and redacted; SSH key sizes are read", () => {
  const rsa = generateKeyPairSync("rsa", { modulusLength: 1024 });
  const ec = generateKeyPairSync("ec", { namedCurve: "P-384" });
  const priv = rsa.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const jwk = rsa.publicKey.export({ format: "jwk" });
  const blob = (parts: Buffer[]) => Buffer.concat(parts.flatMap((p) => { const l = Buffer.alloc(4); l.writeUInt32BE(p.length); return [l, p]; }));
  const n = Buffer.from(jwk.n!, "base64url"), e = Buffer.from(jwk.e!, "base64url");
  const sshPub = `ssh-rsa ${blob([Buffer.from("ssh-rsa"), e, Buffer.concat([Buffer.from([0]), n])]).toString("base64")} ops@halcyon`;
  assert.equal(sshRsaBits(sshPub.split(" ")[1]!), 1024);

  const r = scan(project({
    "keys/server.key": priv,
    "keys/ec.pub.pem": ec.publicKey.export({ type: "spki", format: "pem" }).toString(),
    "home/.ssh/authorized_keys": sshPub + "\n",
  }));
  const p = r.findings.find((f) => f.file === "keys/server.key")!;
  assert.equal(p.algorithm, "rsa");
  assert.equal(p.bits, 1024);
  assert.equal(p.meta?.privateKey, true);
  assert.ok(!p.snippet.includes("MII"), "private key bytes never copied into a finding");
  assert.ok(has(r, "ecdsa", "keys/ec.pub.pem", (f) => f.curve === "secp384r1"));
  assert.ok(has(r, "rsa", "home/.ssh/authorized_keys", (f) => f.bits === 1024));
});

test("globs", () => {
  assert.ok(globToRegExp("test/**").test("test/a/b.js"));
  assert.ok(globToRegExp("*.min.js").test("a/b/c.min.js"));
  assert.ok(!globToRegExp("src/*.ts").test("src/a/b.ts"));
  assert.ok(globToRegExp("fixtures").test("x/fixtures/y.js"));
});

test("inline suppression: bastion-ignore on the line or above, bastion-ignore-file at the top", () => {
  const r = scan(project({
    "a.ts": 'createHash("md5"); // bastion-ignore\n// bastion-ignore: legacy checksum\ncreateHash("sha1");\ncreateHash("md5");\n',
    "b.ts": "// bastion-ignore-file\ncreateHash(\"md5\");\n",
  }));
  assert.deepEqual(r.findings.map((f) => `${f.file}:${f.line}:${f.algorithm}`), ["a.ts:4:md5"]);
});

test("python ssl protocol constants", () => {
  const r = scan(project({ "t.py": "import ssl\na = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)\nb = ssl.PROTOCOL_TLSv1\nc = ssl.TLSVersion.TLSv1_3\n" }));
  assert.deepEqual(r.findings.map((f) => `${f.line}:${f.algorithm}`).sort(), ["2:tls1.2", "3:tls1.0", "4:tls1.3"]);
});
