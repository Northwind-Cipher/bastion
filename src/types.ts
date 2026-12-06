/**
 * BASTION
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 */

/** What a cryptographic algorithm does. Mirrors CycloneDX 1.6 `algorithmProperties.primitive`. */
export type Primitive =
  | "hash" | "signature" | "kem" | "key-agree" | "pke" | "block-cipher" | "stream-cipher"
  | "ae" | "mac" | "kdf" | "drbg" | "protocol" | "library" | "other";

/** Standing against classical attacks. */
export type ClassicalStatus = "broken" | "deprecated" | "acceptable" | "strong";

/** Standing against a cryptographically relevant quantum computer. */
export type QuantumStatus =
  | "vulnerable"   // broken by Shor's algorithm (RSA, ECC, finite-field DH)
  | "weakened"     // security roughly halved by Grover's algorithm (AES-128)
  | "resistant"    // post-quantum or symmetric with adequate margin
  | "n/a";

export type Risk = "critical" | "high" | "medium" | "low" | "none";
export const RISK_ORDER: Risk[] = ["none", "low", "medium", "high", "critical"];
export const riskAtLeast = (r: Risk, floor: Risk): boolean => RISK_ORDER.indexOf(r) >= RISK_ORDER.indexOf(floor);

/** How the algorithm is being used at the place it was found. */
export type Usage = "key-exchange" | "encryption" | "signature" | "hashing" | "integrity" | "transport" | "unknown";

export interface AlgorithmInfo {
  readonly id: string;
  readonly name: string;
  readonly family: string;
  readonly primitive: Primitive;
  readonly classical: ClassicalStatus;
  readonly quantum: QuantumStatus;
  /** NIST post-quantum security category 0–5 (0: none against a quantum adversary). */
  readonly nistLevel: number;
  /** What to migrate to. */
  readonly replacement?: string;
  readonly oid?: string;
  readonly note: string;
}

export type FindingKind = "code" | "config" | "certificate" | "key" | "dependency" | "protocol";

export interface Finding {
  /** Stable id: same file, line, algorithm and detector give the same id across scans. */
  readonly id: string;
  /** Catalogue id, see `catalog.ts`. */
  readonly algorithm: string;
  readonly kind: FindingKind;
  /** Path relative to the scan root, forward slashes. */
  readonly file: string;
  /** 1-based line; 0 when the finding is about a whole file. */
  readonly line: number;
  /** The matched source text, trimmed. Private key material is never included. */
  readonly snippet: string;
  readonly detector: string;
  readonly confidence: "high" | "medium" | "low";
  readonly usage: Usage;
  readonly bits?: number;
  readonly curve?: string;
  readonly meta?: Readonly<Record<string, string | number | boolean>>;
}

export interface ScanResult {
  readonly tool: { readonly name: "bastion"; readonly version: string };
  readonly root: string;
  readonly startedAt: string;
  readonly durationMs: number;
  readonly scannedFiles: number;
  readonly skippedFiles: number;
  readonly findings: readonly Finding[];
}

export interface AssessOptions {
  /** How long the protected data must stay confidential, in years. Default 10. */
  readonly dataLifetimeYears?: number;
  /** How long a migration takes in this organisation, in years. Default 3. */
  readonly migrationYears?: number;
  /** The year the organisation plans for a cryptographically relevant quantum computer. Default 2035. */
  readonly quantumThreatYear?: number;
  /** Override "now" (tests). */
  readonly now?: Date;
}

export interface AssessedFinding extends Finding {
  readonly risk: Risk;
  readonly reasons: readonly string[];
  readonly replacement?: string;
  readonly info: AlgorithmInfo;
  /** Mosca's inequality: data lifetime + migration time exceeds the time left before the threat year. */
  readonly urgent: boolean;
}

export interface Assessment {
  readonly scan: ScanResult;
  readonly options: Required<Omit<AssessOptions, "now">>;
  readonly findings: readonly AssessedFinding[];
  readonly summary: Readonly<Record<Risk, number>> & { readonly total: number; readonly quantumVulnerable: number; readonly urgent: number };
}
