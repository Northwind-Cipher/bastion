/**
 * BASTION
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 */
import type { Finding, FindingKind, Usage } from "../types.js";

/** A finding before the scanner attaches its file and stable id. */
export interface RawFinding {
  readonly algorithm: string;
  readonly kind: FindingKind;
  readonly line: number;
  readonly snippet: string;
  readonly detector: string;
  readonly confidence: Finding["confidence"];
  readonly usage: Usage;
  readonly bits?: number;
  readonly curve?: string;
  readonly meta?: Readonly<Record<string, string | number | boolean>>;
}

export interface Detector {
  readonly name: string;
  /** `rel` is the path relative to the scan root with forward slashes; `ext` is lower-case with the dot. */
  applies(rel: string, ext: string): boolean;
  detect(text: string, rel: string, bytes: Uint8Array): RawFinding[];
}

/** A line-oriented pattern rule. `map` returns zero or more findings for one regex match. */
export interface LineRule {
  readonly id: string;
  readonly re: RegExp;
  readonly map: (m: RegExpExecArray, ctx: LineContext) => Omit<RawFinding, "line" | "snippet" | "detector"> | Omit<RawFinding, "line" | "snippet" | "detector">[] | null;
}

export interface LineContext {
  readonly line: string;
  /** This line and the next few, joined: lets a rule read an option object that spans lines. */
  readonly window: string;
  readonly lineNo: number;
}

const WINDOW = 6;

export function runLineRules(detector: string, rules: readonly LineRule[], text: string): RawFinding[] {
  const lines = text.split(/\r?\n/);
  const out: RawFinding[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.length > 4000) continue; // minified bundles: not source a human migrates
    const window = lines.slice(i, i + WINDOW).join("\n");
    for (const rule of rules) {
      const re = new RegExp(rule.re.source, rule.re.flags.includes("g") ? rule.re.flags : rule.re.flags + "g");
      let m: RegExpExecArray | null;
      while ((m = re.exec(line)) !== null) {
        const mapped = rule.map(m, { line, window, lineNo: i + 1 });
        if (mapped) {
          for (const f of Array.isArray(mapped) ? mapped : [mapped]) {
            out.push({ ...f, line: i + 1, snippet: clip(line.trim()), detector: `${detector}:${rule.id}` });
          }
        }
        if (m[0].length === 0) re.lastIndex++;
      }
    }
  }
  return out;
}

export const clip = (s: string, n = 160): string => (s.length > n ? s.slice(0, n - 1) + "…" : s);

/** Read an integer option from a window of text, e.g. `modulusLength: 2048`. */
export function intOption(window: string, names: string[]): number | undefined {
  for (const name of names) {
    const m = new RegExp(`${name}\\s*[:=]\\s*(\\d{3,5})`).exec(window);
    if (m) return Number(m[1]);
  }
  return undefined;
}

export function strOption(window: string, names: string[]): string | undefined {
  for (const name of names) {
    const m = new RegExp(`${name}\\s*[:=]\\s*['"\`]([\\w.-]+)['"\`]`).exec(window);
    if (m) return m[1];
  }
  return undefined;
}
