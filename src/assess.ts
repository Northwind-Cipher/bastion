/**
 * BASTION
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 *
 * Risk assessment. Separates what is broken today from what a quantum computer breaks later, and
 * within that, what protects long-lived secrets (key exchange and encryption: harvest now, decrypt
 * later) from what can wait (signatures, which matter from the day forgery becomes possible).
 */
import { algorithm } from "./catalog.js";
import type { AssessOptions, AssessedFinding, Assessment, Finding, Risk, ScanResult } from "./types.js";
import { RISK_ORDER } from "./types.js";

export const DEFAULTS = { dataLifetimeYears: 10, migrationYears: 3, quantumThreatYear: 2035 } as const;

const max = (a: Risk, b: Risk): Risk => (RISK_ORDER.indexOf(a) >= RISK_ORDER.indexOf(b) ? a : b);

/** Mosca's inequality: x (shelf life) + y (migration time) > z (years until a CRQC) means act now. */
export function moscaUrgent(o: Required<Omit<AssessOptions, "now">>, now: Date): boolean {
  const z = o.quantumThreatYear - now.getUTCFullYear();
  return o.dataLifetimeYears + o.migrationYears > z;
}

export function assessFinding(f: Finding, opts: AssessOptions = {}): AssessedFinding {
  const o = { ...DEFAULTS, ...stripNow(opts) };
  const now = opts.now ?? new Date();
  const info = algorithm(f.algorithm);
  const reasons: string[] = [];
  let risk: Risk = "none";

  // Classical weaknesses first: these are exploitable today.
  if (info.classical === "broken") {
    if ((info.primitive === "hash") && f.usage === "integrity") { risk = "medium"; reasons.push(`${info.name} inside HMAC is not yet practically broken, but it is deprecated; move to HMAC-SHA-256.`); }
    else if (info.primitive === "hash" && f.usage === "hashing" && f.confidence !== "high") { risk = "high"; reasons.push(`${info.name} is broken for collision resistance; confirm this use is not security-relevant.`); }
    else { risk = "critical"; reasons.push(`${info.name} is broken against classical attacks today.`); }
  } else if (info.classical === "deprecated") {
    risk = "high"; reasons.push(`${info.name} is deprecated.`);
  }
  if (f.algorithm === "rsa" && f.bits !== undefined) {
    if (f.bits < 2048) { risk = max(risk, "critical"); reasons.push(`RSA-${f.bits} is below the 2048-bit minimum (NIST SP 800-131A).`); }
    else if (f.bits < 3072) reasons.push(`RSA-${f.bits} gives 112-bit security, deprecated after 2030 in the NIST IR 8547 draft.`);
  }
  if (f.algorithm === "dsa" || f.algorithm === "dh") {
    if (f.bits !== undefined && f.bits < 2048) { risk = max(risk, "critical"); reasons.push(`${f.bits}-bit ${info.name} is below the 2048-bit minimum.`); }
  }

  // Quantum exposure.
  if (info.quantum === "vulnerable" && info.classical !== "broken") {
    const confidentiality = f.usage === "key-exchange" || f.usage === "encryption" || f.usage === "transport" || info.primitive === "key-agree" || info.primitive === "kem" || (info.primitive === "pke" && f.usage === "unknown");
    if (confidentiality) {
      risk = max(risk, "high");
      reasons.push(`${info.name} is broken by Shor's algorithm. Traffic or data recorded today can be decrypted later (harvest now, decrypt later).`);
    } else {
      risk = max(risk, "medium");
      reasons.push(`${info.name} signatures become forgeable once a cryptographically relevant quantum computer exists.`);
    }
  } else if (info.quantum === "weakened" && risk === "none") {
    risk = "low";
    reasons.push(`${info.name} keeps a reduced margin against Grover's algorithm.`);
  }

  if (f.kind === "certificate" && f.meta?.notAfter && info.quantum === "vulnerable") {
    const yearsValid = (Date.parse(String(f.meta.notAfter)) - now.getTime()) / (365.25 * 864e5);
    if (Date.parse(String(f.meta.notAfter)) > Date.UTC(o.quantumThreatYear, 0, 1)) reasons.push(`Certificate stays valid past ${o.quantumThreatYear} (${yearsValid.toFixed(1)} years left).`);
  }
  if (f.meta?.privateKey === true) {
    risk = max(risk, "high");
    reasons.push("A private key is stored in the repository. Rotate it and move it to a secrets manager or HSM.");
  }

  const urgent = info.quantum === "vulnerable" && (risk === "high" || risk === "critical") && moscaUrgent(o, now);
  if (urgent && reasons.every((r) => !r.startsWith("Mosca"))) reasons.push(`Mosca: ${o.dataLifetimeYears} years of data lifetime + ${o.migrationYears} years of migration exceeds the ${o.quantumThreatYear - now.getUTCFullYear()} years left before ${o.quantumThreatYear}.`);
  if (risk === "none" && info.quantum === "resistant") reasons.push(`${info.name} is quantum-resistant.`);

  return { ...f, risk, reasons, replacement: risk === "none" ? undefined : info.replacement, info, urgent };
}

const stripNow = (o: AssessOptions) => { const { now: _now, ...rest } = o; return Object.fromEntries(Object.entries(rest).filter(([, v]) => v !== undefined)); };

export function assess(scan: ScanResult, opts: AssessOptions = {}): Assessment {
  const options = { ...DEFAULTS, ...stripNow(opts) } as Required<Omit<AssessOptions, "now">>;
  const findings = scan.findings.map((f) => assessFinding(f, opts));
  const summary = { critical: 0, high: 0, medium: 0, low: 0, none: 0, total: findings.length, quantumVulnerable: 0, urgent: 0 };
  for (const f of findings) {
    summary[f.risk]++;
    if (f.info.quantum === "vulnerable") summary.quantumVulnerable++;
    if (f.urgent) summary.urgent++;
  }
  findings.sort((a, b) => RISK_ORDER.indexOf(b.risk) - RISK_ORDER.indexOf(a.risk) || a.file.localeCompare(b.file) || a.line - b.line);
  return { scan, options, findings, summary };
}
