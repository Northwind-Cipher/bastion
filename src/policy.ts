/**
 * BASTION
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 *
 * The CI guardrail. An institution writes down which algorithms it has retired and what risk level
 * fails a build; `bastion check` enforces it and can emit SARIF for code-scanning dashboards.
 */
import { readFileSync } from "node:fs";
import { globToRegExp } from "./scan.js";
import type { AssessedFinding, Assessment, Risk } from "./types.js";
import { riskAtLeast } from "./types.js";
import { VERSION } from "./version.js";

export interface Waiver {
  /** Glob over the finding's file path. */
  readonly path?: string;
  /** Catalogue id. */
  readonly algorithm?: string;
  /** A specific finding id. */
  readonly id?: string;
  readonly reason: string;
  /** ISO date; the waiver stops applying after it. */
  readonly expires?: string;
}

export interface Policy {
  /** Fail when a finding is at or above this risk. Default "high". */
  readonly failOn?: Risk;
  /** Algorithms the institution has chosen to retire: any occurrence fails, whatever its risk. */
  readonly retire?: readonly string[];
  /** Ignore findings below this confidence. Default: none ignored. */
  readonly minConfidence?: "high" | "medium" | "low";
  readonly waivers?: readonly Waiver[];
}

export const DEFAULT_POLICY: Required<Omit<Policy, "waivers" | "minConfidence">> & Pick<Policy, "waivers" | "minConfidence"> = {
  failOn: "high",
  retire: ["md5", "sha1", "des", "3des", "rc4", "ssl2", "ssl3", "tls1.0", "tls1.1", "jwt-none", "lib-pycrypto"],
  waivers: [],
};

export interface Violation { readonly finding: AssessedFinding; readonly rule: "retired" | "risk" }
export interface CheckResult {
  readonly passed: boolean;
  readonly violations: readonly Violation[];
  readonly waived: ReadonlyArray<{ finding: AssessedFinding; waiver: Waiver }>;
  readonly expiredWaivers: readonly Waiver[];
  readonly policy: Policy;
}

export function loadPolicy(path?: string): Policy {
  if (!path) return DEFAULT_POLICY;
  const p = JSON.parse(readFileSync(path, "utf8")) as Policy;
  return { ...DEFAULT_POLICY, ...p };
}

const CONF = { low: 0, medium: 1, high: 2 } as const;

export function check(a: Assessment, policy: Policy = DEFAULT_POLICY, now = new Date()): CheckResult {
  const p = { ...DEFAULT_POLICY, ...policy };
  const live = (p.waivers ?? []).filter((w) => !w.expires || Date.parse(w.expires) >= now.getTime());
  const expiredWaivers = (p.waivers ?? []).filter((w) => w.expires && Date.parse(w.expires) < now.getTime());
  const matchers = live.map((w) => ({ w, re: w.path ? globToRegExp(w.path) : undefined }));
  const violations: Violation[] = [];
  const waived: Array<{ finding: AssessedFinding; waiver: Waiver }> = [];
  for (const f of a.findings) {
    if (p.minConfidence && CONF[f.confidence] < CONF[p.minConfidence]) continue;
    const rule: Violation["rule"] | undefined = p.retire.includes(f.algorithm) ? "retired" : riskAtLeast(f.risk, p.failOn) && f.risk !== "none" ? "risk" : undefined;
    if (!rule) continue;
    const hit = matchers.find(({ w, re }) => (!w.id || w.id === f.id) && (!w.algorithm || w.algorithm === f.algorithm) && (!re || re.test(f.file)) && (w.id || w.algorithm || w.path));
    if (hit) waived.push({ finding: f, waiver: hit.w });
    else violations.push({ finding: f, rule });
  }
  return { passed: violations.length === 0, violations, waived, expiredWaivers, policy: p };
}

/** SARIF 2.1.0 for GitHub code scanning and other dashboards. */
export function toSarif(a: Assessment, result?: CheckResult): Record<string, unknown> {
  const violating = new Set(result?.violations.map((v) => v.finding.id));
  const rules = [...new Map(a.findings.filter((f) => f.risk !== "none").map((f) => [f.algorithm, f])).values()].map((f) => ({
    id: `bastion/${f.algorithm}`,
    name: f.info.name.replace(/[^A-Za-z0-9]/g, ""),
    shortDescription: { text: `${f.info.name}: ${f.info.classical === "broken" ? "broken" : f.info.quantum === "vulnerable" ? "quantum-vulnerable" : f.info.classical}` },
    fullDescription: { text: f.info.note },
    help: { text: f.info.replacement ? `Replace with ${f.info.replacement}.` : f.info.note },
    properties: { tags: ["cryptography", "post-quantum"], "security-severity": { critical: "9.0", high: "7.5", medium: "5.0", low: "3.0", none: "0" }[f.risk] },
  }));
  const level = (r: Risk) => (r === "critical" || r === "high" ? "error" : r === "medium" ? "warning" : "note");
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "BASTION", version: VERSION, informationUri: "https://northwindcipher.com/bastion", rules } },
      results: a.findings.filter((f) => f.risk !== "none").map((f) => ({
        ruleId: `bastion/${f.algorithm}`,
        level: result ? (violating.has(f.id) ? "error" : "note") : level(f.risk),
        message: { text: `${f.info.name}${f.bits ? `-${f.bits}` : ""}: ${f.reasons.join(" ")}${f.replacement ? ` Replace with ${f.replacement}.` : ""}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, ...(f.line ? { region: { startLine: f.line } } : {}) } }],
        partialFingerprints: { bastionFindingId: f.id },
      })),
    }],
  };
}
