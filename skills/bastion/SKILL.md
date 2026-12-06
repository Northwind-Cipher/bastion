---
name: bastion
description: Use when the user asks about post-quantum readiness, quantum-safe or PQC migration, a cryptography inventory or CBOM, weak or deprecated algorithms (MD5, SHA-1, RSA, ECDH, TLS 1.0/1.1), ML-KEM or ML-DSA, or wants to find and upgrade cryptography in a codebase.
---

# BASTION: post-quantum migration

BASTION is a local command-line tool. It reads the code, configuration, certificates, keys and dependency manifests in a directory and nothing leaves the machine.

Run it with `npx --yes github:Northwind-Cipher/bastion <command>` (Node 24 or later for `validate`; the scanner runs on Node 20+). The first run builds it, which takes a little while.

## Workflow

1. **Inventory and risk**: `bastion scan <path>` prints findings by risk. Use `--format json` when you need to reason over the results.
   - critical: broken today (MD5/SHA-1 for hashing or signatures, DES, RC4, SSL, RSA under 2048 bits)
   - high: harvest-now-decrypt-later exposure (RSA/ECDH/DH key exchange and encryption), deprecated protocols, private keys in the repository
   - medium: quantum-vulnerable signatures (RSA, ECDSA, Ed25519)
   - low: margins reduced by Grover (AES-128)
   - `urgent` means Mosca's inequality holds: data lifetime + migration time outlasts the years until the threat year. Tune with `--lifetime`, `--migration`, `--threat-year`.
2. **Plan**: `bastion plan <path>` writes a phased plan: fix what is broken, protect confidentiality, migrate signatures, widen margins.
3. **CBOM**: `bastion cbom <path> -o cbom.json` writes CycloneDX 1.6.
4. **Upgrades**: `bastion upgrade <path>` prints a unified diff of the rewrites it supports (weak hashes, RSA key sizes, minimum TLS versions, server protocol lists, OpenSSL defaults). Show the diff to the user. Apply only when they agree: `--apply`, or `--branch <name>` to commit on a new branch.
5. **Validate**: save a baseline first (`bastion scan <path> --format json -o baseline.json`), then after changes run `bastion validate <path> --baseline baseline.json`. It runs a real ML-KEM-768, hybrid X25519+ML-KEM-768 and ML-DSA-65 self-test on this runtime and fails on regressions.
6. **Guardrail**: `bastion check <path>` exits 1 on retired algorithms or findings at or above `failOn`. Policy: `bastion.policy.json` (retire list, failOn, expiring waivers).

## Rules

- Never apply upgrades without showing the diff and getting a yes.
- Key exchange and asymmetric encryption migrate to hybrid X25519 + ML-KEM-768 first; signatures to ML-DSA-65 (or a hybrid) next. Say which changes need an engineer (protocol and key-management changes) rather than implying everything is automatic.
- Private key findings are redacted by design. Do not try to print the key material.
- Do not describe BASTION output as a compliance certification.
- Licence: BUSL-1.1. Free for development, evaluation, personal projects and open-source repositories; production use by a business needs a NorthWind Cipher licence.
