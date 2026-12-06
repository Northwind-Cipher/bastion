#!/usr/bin/env node
/**
 * BASTION
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { assess } from "./assess.js";
import { CATALOG } from "./catalog.js";
import { toCbom, validateCbom } from "./cbom.js";
import { plan, planMarkdown } from "./plan.js";
import { check, loadPolicy, toSarif } from "./policy.js";
import { scan } from "./scan.js";
import { RISK_ORDER, riskAtLeast, type AssessOptions, type Assessment, type Finding, type Risk, type ScanResult } from "./types.js";
import { applyUpgrades, commitUpgrades, proposeUpgrades } from "./upgrade.js";
import { compare, selfTest } from "./validate.js";
import { VERSION } from "./version.js";

const HELP = `BASTION ${VERSION}: post-quantum cryptographic migration. Runs locally; nothing leaves this machine.

Usage: bastion <command> [path] [options]

Commands
  scan [path]       discover cryptography and assess it          --format table|json|sarif  -o <file>
  cbom [path]       write a CycloneDX 1.6 cryptography BOM       -o <file>  --name <app>
  plan [path]       a phased post-quantum migration plan         --format md|json  -o <file>
  upgrade [path]    supported rewrites as a reviewable diff      --apply  --branch <name>  -o <diff>  --pr-body <file>
  check [path]      CI guardrail: fail on retired algorithms     --policy <file> (default: bastion.policy.json if present)  --format text|json|sarif  -o <file>
  validate [path]   self-test PQC support; compare to a baseline --baseline <scan.json>
  algorithms        the algorithm catalogue

Assessment options (scan, cbom, plan, check)
  --lifetime <years>     how long data must stay confidential (default 10)
  --migration <years>    how long a migration takes here (default 3)
  --threat-year <year>   planning year for a quantum computer (default 2035)
  --ignore <glob>        skip paths (repeatable); .bastionignore is read too

Exit codes: 0 ok · 1 policy violations or failed validation · 2 usage error
Licence: BUSL-1.1. Free for development and evaluation; production use needs a NorthWind Cipher licence.`;

interface Args { _: string[]; flags: Record<string, string | boolean>; multi: Record<string, string[]> }
function parse(argv: string[]): Args {
  const a: Args = { _: [], flags: {}, multi: {} };
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i]!;
    if (t === "-o") { a.flags.out = argv[++i] ?? ""; continue; }
    if (t.startsWith("--")) {
      const [k, inline] = t.slice(2).split("=", 2) as [string, string | undefined];
      const v = inline ?? (argv[i + 1] && !argv[i + 1]!.startsWith("-") && !["apply", "help", "version", "no-color"].includes(k) ? argv[++i]! : true);
      a.flags[k] = v;
      if (typeof v === "string") (a.multi[k] ??= []).push(v);
    } else a._.push(t);
  }
  return a;
}

const tty = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code: number) => (s: string) => (tty ? `\x1b[${code}m${s}\x1b[0m` : s);
const C = { red: paint(31), yellow: paint(33), green: paint(32), dim: paint(2), bold: paint(1), cyan: paint(36), magenta: paint(35) };
const RISK_PAINT: Record<Risk, (s: string) => string> = { critical: (s) => C.bold(C.red(s)), high: C.red, medium: C.yellow, low: C.cyan, none: C.green };

function assessOpts(a: Args): AssessOptions {
  const n = (k: string) => (typeof a.flags[k] === "string" ? Number(a.flags[k]) : undefined);
  return { dataLifetimeYears: n("lifetime"), migrationYears: n("migration"), quantumThreatYear: n("threat-year") };
}

function emit(a: Args, text: string): void {
  if (typeof a.flags.out === "string" && a.flags.out) { writeFileSync(a.flags.out, text.endsWith("\n") ? text : text + "\n"); console.error(C.dim(`wrote ${a.flags.out}`)); }
  else process.stdout.write(text.endsWith("\n") ? text : text + "\n");
}

function table(as: Assessment): string {
  const s = as.summary;
  const out: string[] = [];
  out.push(C.bold(`BASTION ${VERSION}`) + C.dim(`  ${as.scan.scannedFiles} files scanned in ${as.scan.durationMs} ms · ${as.scan.root}`), "");
  if (!as.findings.length) { out.push(C.green("  No cryptography found.")); return out.join("\n"); }
  const rows = as.findings.filter((f) => f.risk !== "none");
  for (const f of rows.slice(0, 200)) {
    const alg = `${f.info.name}${f.bits ? `-${f.bits}` : ""}${f.curve ? ` ${f.curve}` : ""}`;
    out.push(`  ${RISK_PAINT[f.risk](f.risk.toUpperCase().padEnd(8))} ${alg.padEnd(22)} ${C.dim(`${f.file}${f.line ? `:${f.line}` : ""}`)}${f.urgent ? C.magenta("  urgent") : ""}`);
    out.push(`  ${" ".repeat(8)} ${C.dim(f.reasons[0] ?? "")}`);
  }
  if (rows.length > 200) out.push(C.dim(`  … ${rows.length - 200} more (use --format json)`));
  const ok = as.findings.filter((f) => f.risk === "none");
  if (ok.length) out.push("", C.green(`  ${ok.length} finding${ok.length === 1 ? "" : "s"} already quantum-resistant or strong: `) + C.dim([...new Set(ok.map((f) => f.info.name))].join(", ")));
  out.push("", `  ${RISK_PAINT.critical(`${s.critical} critical`)} · ${RISK_PAINT.high(`${s.high} high`)} · ${RISK_PAINT.medium(`${s.medium} medium`)} · ${RISK_PAINT.low(`${s.low} low`)} · ${s.quantumVulnerable} quantum-vulnerable · ${C.magenta(`${s.urgent} urgent`)}`);
  out.push(C.dim(`  next: bastion plan · bastion cbom -o cbom.json · bastion upgrade`));
  return out.join("\n");
}

export async function main(argv = process.argv.slice(2)): Promise<number> {
  const a = parse(argv);
  const cmd = a._[0];
  const target = a._[1] ?? ".";
  if (a.flags.version || cmd === "version") { console.log(VERSION); return 0; }
  if (!cmd || a.flags.help || cmd === "help") { console.log(HELP); return cmd || a.flags.help ? 0 : 2; }
  const doScan = () => scan(target, { ignore: a.multi.ignore });
  const format = typeof a.flags.format === "string" ? a.flags.format : undefined;

  switch (cmd) {
    case "scan": {
      const as = assess(doScan(), assessOpts(a));
      emit(a, format === "json" ? JSON.stringify(as, null, 2) : format === "sarif" ? JSON.stringify(toSarif(as), null, 2) : table(as));
      return 0;
    }
    case "cbom": {
      const cbom = toCbom(assess(doScan(), assessOpts(a)), { name: typeof a.flags.name === "string" ? a.flags.name : undefined });
      const problems = validateCbom(cbom);
      if (problems.length) { console.error(problems.join("\n")); return 1; }
      emit(a, JSON.stringify(cbom, null, 2));
      return 0;
    }
    case "plan": {
      const p = plan(assess(doScan(), assessOpts(a)));
      emit(a, format === "json" ? JSON.stringify(p, null, 2) : planMarkdown(p));
      return 0;
    }
    case "upgrade": {
      const as = assess(doScan(), assessOpts(a));
      const p = proposeUpgrades(as);
      if (!p.edits.length) { console.log("No supported upgrades apply. See `bastion plan` for the work that needs an engineer."); return 0; }
      if (typeof a.flags["pr-body"] === "string") writeFileSync(a.flags["pr-body"], p.pullRequestBody + "\n");
      if (typeof a.flags.branch === "string") {
        const sha = commitUpgrades(p, as.scan.root, a.flags.branch);
        console.log(`${p.edits.length} edits committed on ${a.flags.branch} (${sha.slice(0, 12)}). Push it and open a pull request with the generated body.`);
      } else if (a.flags.apply) {
        const files = applyUpgrades(p, as.scan.root);
        console.log(`${p.edits.length} edits applied in ${files.length} files.`);
      } else emit(a, p.diff);
      return 0;
    }
    case "check": {
      const as = assess(doScan(), assessOpts(a));
      const r = check(as, loadPolicy(typeof a.flags.policy === "string" ? a.flags.policy : existsSync(join(target, "bastion.policy.json")) ? join(target, "bastion.policy.json") : undefined));
      if (format === "json") emit(a, JSON.stringify({ passed: r.passed, violations: r.violations.map((v) => ({ rule: v.rule, id: v.finding.id, algorithm: v.finding.algorithm, risk: v.finding.risk, file: v.finding.file, line: v.finding.line })), waived: r.waived.length, expiredWaivers: r.expiredWaivers }, null, 2));
      else if (format === "sarif") emit(a, JSON.stringify(toSarif(as, r), null, 2));
      else {
        const lines = r.violations.map((v) => `  ${RISK_PAINT[v.finding.risk](v.rule === "retired" ? "RETIRED " : v.finding.risk.toUpperCase().padEnd(8))} ${v.finding.info.name.padEnd(22)} ${C.dim(`${v.finding.file}:${v.finding.line}`)}`);
        emit(a, [r.passed ? C.green(`BASTION check passed`) + C.dim(` (${as.findings.length} findings, ${r.waived.length} waived)`) : C.red(`BASTION check failed: ${r.violations.length} violation${r.violations.length === 1 ? "" : "s"}`), ...lines, ...r.expiredWaivers.map((w) => C.yellow(`  expired waiver: ${w.reason} (${w.expires})`))].join("\n"));
      }
      return r.passed ? 0 : 1;
    }
    case "validate": {
      const st = selfTest();
      console.log(C.bold(`Post-quantum self-test · ${st.runtime}`));
      for (const c of st.checks) console.log(`  ${c.ok ? C.green("✓") : C.red("✕")} ${c.name}  ${C.dim(c.detail)}`);
      let ok = st.ok;
      if (typeof a.flags.baseline === "string") {
        const raw = JSON.parse(readFileSync(a.flags.baseline, "utf8")) as ScanResult | Assessment;
        const before = "scan" in raw ? raw.scan : raw;
        const cmp = compare(before, doScan());
        console.log("", C.bold("Against the baseline"), `  ${C.green(`${cmp.resolved.length} resolved`)} · ${cmp.changed.length} upgraded in place · ${cmp.remaining.length} remaining · ${cmp.introduced.length ? C.red(`${cmp.introduced.length} introduced`) : "0 introduced"}`);
        for (const c of cmp.changed) console.log(`  ${C.green("↑")} ${c.before.algorithm}${c.before.bits ? `-${c.before.bits}` : ""} → ${c.after.algorithm}${c.after.bits ? `-${c.after.bits}` : ""} ${C.dim(`${c.after.file}:${c.after.line}`)}`);
        for (const f of cmp.introduced) console.log(`  ${C.yellow("+")} ${f.algorithm} ${C.dim(`${f.file}:${f.line}`)}`);
        const opts = assessOpts(a);
        const risk = (f: Finding) => assess({ ...before, findings: [f] }, opts).findings[0]!;
        const regressions = [
          ...cmp.introduced.map(risk).filter((f) => riskAtLeast(f.risk, "high")),
          ...cmp.changed.filter((c) => RISK_ORDER.indexOf(risk(c.after).risk) > RISK_ORDER.indexOf(risk(c.before).risk)).map((c) => risk(c.after)),
        ];
        for (const f of regressions) console.log(`  ${C.red("regression")} ${f.info.name} ${f.risk} ${C.dim(`${f.file}:${f.line}`)}`);
        if (regressions.length) ok = false;
      }
      return ok ? 0 : 1;
    }
    case "algorithms": {
      for (const x of Object.values(CATALOG)) console.log(`${x.id.padEnd(18)} ${x.name.padEnd(36)} classical:${x.classical.padEnd(11)} quantum:${x.quantum.padEnd(11)} L${x.nistLevel}`);
      return 0;
    }
    default:
      console.error(`unknown command: ${cmd}\n\n${HELP}`);
      return 2;
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href || process.argv[1]?.endsWith("bastion")) {
  main().then((code) => { process.exitCode = code; }, (e: Error) => { console.error(`bastion: ${e.message}`); process.exitCode = 2; });
}
