/**
 * BASTION
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 *
 * CycloneDX 1.6 cryptography bill of materials (CBOM). One component per distinct algorithm (or
 * certificate, key, library), with every place it was found recorded as an evidence occurrence.
 */
import { createHash, randomUUID } from "node:crypto";
import type { AssessedFinding, Assessment, Primitive } from "./types.js";
import { VERSION } from "./version.js";

export interface CbomComponent {
  "bom-ref": string;
  type: "cryptographic-asset" | "library";
  name: string;
  version?: string;
  description?: string;
  cryptoProperties?: Record<string, unknown>;
  evidence: { occurrences: Array<{ location: string; line?: number; additionalContext?: string }> };
  properties: Array<{ name: string; value: string }>;
}

export interface Cbom {
  bomFormat: "CycloneDX";
  specVersion: "1.6";
  serialNumber: string;
  version: 1;
  metadata: Record<string, unknown>;
  components: CbomComponent[];
}

/** CycloneDX 1.6 primitive vocabulary. */
const PRIMITIVE: Record<Primitive, string> = {
  hash: "hash", signature: "signature", kem: "kem", "key-agree": "key-agree", pke: "pke", "block-cipher": "block-cipher",
  "stream-cipher": "stream-cipher", ae: "ae", mac: "mac", kdf: "kdf", drbg: "drbg", protocol: "other", library: "other", other: "other",
};

const FUNCTIONS: Record<string, string[]> = {
  "key-exchange": ["keygen", "encapsulate", "decapsulate"], encryption: ["encrypt", "decrypt"], signature: ["sign", "verify"],
  hashing: ["digest"], integrity: ["tag"], transport: ["keyderive"], unknown: ["unknown"],
};

function assetKey(f: AssessedFinding): string {
  if (f.kind === "certificate") return `cert:${f.meta?.subject ?? f.file}:${f.algorithm}`;
  if (f.kind === "dependency") return `lib:${f.meta?.library ?? f.snippet}`;
  return `alg:${f.algorithm}:${f.bits ?? ""}:${f.curve ?? ""}`;
}

function component(group: AssessedFinding[]): CbomComponent {
  const f = group[0]!;
  const ref = `bastion:${createHash("sha256").update(assetKey(f)).digest("hex").slice(0, 12)}`;
  const worst = group.reduce((w, g) => (["none", "low", "medium", "high", "critical"].indexOf(g.risk) > ["none", "low", "medium", "high", "critical"].indexOf(w) ? g.risk : w), "none" as AssessedFinding["risk"]);
  const properties = [
    { name: "bastion:risk", value: worst },
    { name: "bastion:quantum", value: f.info.quantum },
    { name: "bastion:classical", value: f.info.classical },
    { name: "bastion:occurrences", value: String(group.length) },
    ...(f.replacement ? [{ name: "bastion:replacement", value: f.replacement }] : []),
    ...(group.some((g) => g.urgent) ? [{ name: "bastion:urgent", value: "true" }] : []),
  ];
  const evidence = { occurrences: group.map((g) => ({ location: g.file, ...(g.line ? { line: g.line } : {}), additionalContext: g.snippet })) };

  if (f.kind === "dependency") {
    return { "bom-ref": ref, type: "library", name: String(f.meta?.library ?? f.snippet), ...(f.meta?.version ? { version: String(f.meta.version) } : {}), description: f.info.note, evidence, properties };
  }
  const paramSet = f.bits ? String(f.bits) : f.curve ?? (f.algorithm.match(/-(\d+)$/)?.[1] ?? undefined);
  if (f.kind === "certificate") {
    return {
      "bom-ref": ref, type: "cryptographic-asset", name: `certificate ${f.meta?.subject ?? ""}`.trim(), evidence, properties,
      cryptoProperties: {
        assetType: "certificate",
        certificateProperties: { subjectName: String(f.meta?.subject ?? ""), notValidAfter: String(f.meta?.notAfter ?? ""), certificateFormat: "X.509", signatureAlgorithmRef: f.info.name },
      },
    };
  }
  if (f.kind === "key") {
    return {
      "bom-ref": ref, type: "cryptographic-asset", name: `${f.info.name}${paramSet ? `-${paramSet}` : ""} key`, evidence, properties,
      cryptoProperties: { assetType: "related-crypto-material", relatedCryptoMaterialProperties: { type: f.meta?.privateKey ? "private-key" : "public-key", ...(f.bits ? { size: f.bits } : {}), algorithmRef: f.info.name } },
    };
  }
  if (f.info.primitive === "protocol") {
    const m = /^tls(\d\.\d)$/.exec(f.algorithm);
    return { "bom-ref": ref, type: "cryptographic-asset", name: f.info.name, evidence, properties, cryptoProperties: { assetType: "protocol", protocolProperties: { type: f.algorithm.startsWith("ssh") ? "ssh" : "tls", ...(m ? { version: m[1] } : {}) } } };
  }
  return {
    "bom-ref": ref, type: "cryptographic-asset", name: `${f.info.name}${f.bits && !f.info.name.includes(String(f.bits)) ? `-${f.bits}` : ""}${f.curve ? ` (${f.curve})` : ""}`, evidence, properties,
    cryptoProperties: {
      assetType: "algorithm",
      ...(f.info.oid ? { oid: f.info.oid } : {}),
      algorithmProperties: {
        primitive: PRIMITIVE[f.info.primitive],
        ...(paramSet ? { parameterSetIdentifier: paramSet } : {}),
        ...(f.curve ? { curve: f.curve } : {}),
        executionEnvironment: "software-plain-ram",
        cryptoFunctions: [...new Set(group.flatMap((g) => FUNCTIONS[g.usage] ?? ["unknown"]))],
        classicalSecurityLevel: f.bits && f.algorithm === "rsa" ? (f.bits >= 3072 ? 128 : f.bits >= 2048 ? 112 : 80) : undefined,
        nistQuantumSecurityLevel: f.info.nistLevel,
      },
    },
  };
}

export function toCbom(a: Assessment, opts: { name?: string; serial?: string } = {}): Cbom {
  const groups = new Map<string, AssessedFinding[]>();
  for (const f of a.findings) { const k = assetKey(f); const g = groups.get(k); if (g) g.push(f); else groups.set(k, [f]); }
  const components = [...groups.values()].map(component).sort((x, y) => x.name.localeCompare(y.name));
  for (const c of components) {
    const ap = (c.cryptoProperties?.algorithmProperties as Record<string, unknown> | undefined);
    if (ap && ap.classicalSecurityLevel === undefined) delete ap.classicalSecurityLevel;
  }
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: opts.serial ?? `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: a.scan.startedAt,
      tools: { components: [{ type: "application", name: "bastion", version: VERSION, publisher: "NorthWind Cipher" }] },
      component: { type: "application", name: opts.name ?? a.scan.root.split(/[\\/]/).pop() ?? "scan", "bom-ref": "root" },
      properties: [
        { name: "bastion:summary", value: JSON.stringify(a.summary) },
        { name: "bastion:assumptions", value: JSON.stringify(a.options) },
      ],
    },
    components,
  };
}

/** Structural checks for the parts of CycloneDX 1.6 this tool emits. Returns a list of problems (empty: valid). */
export function validateCbom(c: Cbom): string[] {
  const problems: string[] = [];
  if (c.bomFormat !== "CycloneDX") problems.push("bomFormat must be CycloneDX");
  if (c.specVersion !== "1.6") problems.push("specVersion must be 1.6");
  if (!/^urn:uuid:[0-9a-f-]{36}$/.test(c.serialNumber)) problems.push("serialNumber must be a urn:uuid");
  const refs = new Set<string>();
  const assetTypes = new Set(["algorithm", "certificate", "protocol", "related-crypto-material"]);
  const primitives = new Set(["drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner", "other", "unknown"]);
  for (const comp of c.components) {
    if (refs.has(comp["bom-ref"])) problems.push(`duplicate bom-ref ${comp["bom-ref"]}`);
    refs.add(comp["bom-ref"]);
    if (comp.type === "cryptographic-asset") {
      const cp = comp.cryptoProperties as { assetType?: string; algorithmProperties?: { primitive?: string; nistQuantumSecurityLevel?: number } } | undefined;
      if (!cp || !assetTypes.has(cp.assetType ?? "")) problems.push(`${comp.name}: cryptoProperties.assetType missing or invalid`);
      if (cp?.assetType === "algorithm") {
        if (!primitives.has(cp.algorithmProperties?.primitive ?? "")) problems.push(`${comp.name}: invalid primitive`);
        const l = cp.algorithmProperties?.nistQuantumSecurityLevel;
        if (l === undefined || l < 0 || l > 6) problems.push(`${comp.name}: nistQuantumSecurityLevel out of range`);
      }
    }
    if (!comp.evidence.occurrences.length) problems.push(`${comp.name}: no evidence occurrences`);
  }
  return problems;
}
