# BASTION

**Post-quantum cryptographic migration, from inventory to merged upgrade.** By [NorthWind Cipher](https://northwind-cipher.netlify.app/).

BASTION finds the cryptography in a codebase, rates its quantum risk, writes a CycloneDX 1.6 cryptography bill of materials, plans the migration in phases, proposes the rewrites it can make as a reviewable diff, checks that the upgrade did not regress, and guards CI so retired algorithms do not come back.

It runs on your machine or your CI runner. No code, keys or findings are sent anywhere.

> Status: early release (0.1). Detection is pattern- and parser-based. It finds a lot, but not everything, so treat the inventory as a strong starting point, not a guarantee of completeness. BASTION does not certify compliance with any standard.

## Install

```sh
npm install -g github:Northwind-Cipher/bastion
# or run without installing
npx --yes github:Northwind-Cipher/bastion scan .
```

Node 20 or later runs the scanner. `bastion validate` needs Node 24.7 or later, which ships ML-KEM and ML-DSA through OpenSSL 3.5.

## Commands

| Command | What it does |
|---|---|
| `bastion scan [path]` | Discover cryptography and assess it. `--format table\|json\|sarif` |
| `bastion plan [path]` | Phased migration plan (Markdown or JSON) |
| `bastion cbom [path] -o cbom.json` | CycloneDX 1.6 CBOM with evidence for every component |
| `bastion upgrade [path]` | Supported rewrites as a unified diff. `--apply`, or `--branch <name>` to commit for a pull request, `--pr-body <file>` |
| `bastion validate [path] --baseline scan.json` | Post-quantum self-test on this runtime, then a before/after comparison that fails on regressions |
| `bastion check [path]` | CI guardrail. Exit 1 on violations. `--policy <file>`, `--format sarif` |
| `bastion algorithms` | The algorithm catalogue |

### What it reads

- **Code**: JavaScript/TypeScript (Node crypto, WebCrypto, TLS options, node-forge, CryptoJS, JOSE), Python (hashlib, pyca/cryptography, PyCryptodome, ssl), Go, Java/Kotlin (JCA), C/C++ (OpenSSL), C#, Rust.
- **Configuration**: nginx, Apache, HAProxy-style TLS directives and cipher strings (exclusions respected), OpenSSL config, `sshd_config`/`ssh_config`, and TLS settings in YAML/JSON.
- **Material**: PEM and DER certificates (key type, size, curve, signature hash, expiry), public keys, SSH keys. Private keys are flagged and **redacted**; key bytes are never copied into a finding.
- **Dependencies**: `package.json`, `requirements*.txt`, `Pipfile`, `pyproject.toml`, `go.mod`, `Cargo.toml`, `pom.xml`, `build.gradle`.

### How risk is rated

| Risk | Meaning | Examples |
|---|---|---|
| critical | Broken today | MD5/SHA-1 for signatures or hashing, DES, RC4, SSL 2/3, RSA under 2048 bits |
| high | Exposed to harvest-now-decrypt-later, deprecated, or a committed private key | RSA/ECDH/DH key exchange and encryption, TLS 1.0/1.1, 3DES |
| medium | Quantum-vulnerable signatures | RSA, ECDSA, Ed25519 signatures |
| low | Margin reduced by Grover's algorithm | AES-128 |
| none | Quantum-resistant or strong | ML-KEM, X25519MLKEM768, ML-DSA, SLH-DSA, AES-256, SHA-256+ |

A finding is **urgent** when Mosca's inequality holds: how long the data must stay secret plus how long the migration takes is longer than the years until the planning threat year. Defaults: 10 years, 3 years, 2035. Change them with `--lifetime`, `--migration` and `--threat-year`.

### Policy

`bastion check` uses `bastion.policy.json` in the scanned directory if present, otherwise [policy/default.json](policy/default.json):

```json
{
  "failOn": "high",
  "retire": ["md5", "sha1", "des", "3des", "rc4", "ssl2", "ssl3", "tls1.0", "tls1.1", "jwt-none", "lib-pycrypto"],
  "waivers": [
    { "path": "legacy/**", "algorithm": "sha1", "reason": "vendor protocol, replacement in Q3", "expires": "2027-06-30" }
  ]
}
```

Waivers expire. An expired waiver stops applying and is reported.

To suppress one line in code, put `bastion-ignore` in a comment on that line or alone on the line above. `bastion-ignore-file` in the first ten lines skips the file. `.bastionignore` takes globs.

## GitHub Action

```yaml
- uses: Northwind-Cipher/bastion@main
  with:
    path: .
    sarif: bastion.sarif   # uploaded to code scanning; needs security-events: write
```

## Claude Code plugin

This repository is also a Claude Code plugin: a `bastion` skill and the `/pqc-scan`, `/pqc-plan`, `/pqc-upgrade` and `/pqc-cbom` commands.

```
/plugin marketplace add Northwind-Cipher/claude-plugins
/plugin install bastion@northwind-cipher
```

## Library

```ts
import { scan, assess, toCbom, plan, proposeUpgrades, check } from "@northwind-cipher/bastion";
const assessment = assess(scan("."), { dataLifetimeYears: 15 });
```

## BASTION Enterprise

Fleet scanning across many repositories, an aggregated organisation CBOM, automated pull requests, executive reports and signed licences are in BASTION Enterprise. Contact NorthWind Cipher.

## Licence

[Business Source License 1.1](LICENSE). Free for development, testing, evaluation, education, personal projects, and scanning open-source repositories. Production use by a business needs a commercial licence from NorthWind Cipher. Each version converts to Apache 2.0 on its change date (2030-12-07 for 0.1.0).
