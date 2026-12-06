/**
 * BASTION
 * Copyright (c) 2026 NorthWind Cipher Private Limited
 * SPDX-License-Identifier: BUSL-1.1
 *
 * Local discovery. Reads files under a root and runs every detector. Nothing leaves the machine.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative, resolve, sep } from "node:path";
import { codeDetectors } from "./detectors/code.js";
import { configDetectors } from "./detectors/config.js";
import { manifestDetector } from "./detectors/manifest.js";
import { materialDetector } from "./detectors/material.js";
import type { Detector } from "./detectors/common.js";
import type { Finding, ScanResult } from "./types.js";
import { VERSION } from "./version.js";

export const DETECTORS: readonly Detector[] = [...codeDetectors, ...configDetectors, manifestDetector, materialDetector];

const SKIP_DIRS = new Set([".git", ".hg", ".svn", "node_modules", "bower_components", "dist", "build", "out", "target", "vendor", ".venv", "venv", "env", "__pycache__", ".next", ".nuxt", "coverage", ".gradle", ".idea", ".vscode", ".terraform", ".cache", ".bastion"]);
const BINARY_OK = /\.(der|cer|crt)$/i;
const MAX_BYTES = 2 * 1024 * 1024;

export interface ScanOptions {
  /** Extra path patterns to ignore (simple globs: `*`, `**`, `?`). `.bastionignore` in the root is read too. */
  readonly ignore?: readonly string[];
  /** Restrict to these detectors by name prefix, e.g. ["code/js", "material"]. */
  readonly detectors?: readonly string[];
  readonly maxFileBytes?: number;
}

/** Simple glob to RegExp: `**` any depth, `*` within a segment, `?` one char. A pattern without `/` matches any segment. */
export function globToRegExp(glob: string): RegExp {
  const g = glob.trim().replace(/\\/g, "/").replace(/^\.\//, "");
  let re = "";
  for (let i = 0; i < g.length; i++) {
    const c = g[i]!;
    if (c === "*" && g[i + 1] === "*") { re += ".*"; i++; if (g[i + 1] === "/") i++; }
    else if (c === "*") re += "[^/]*";
    else if (c === "?") re += "[^/]";
    else re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  return g.includes("/") ? new RegExp(`^${re.replace(/\/$/, "(/.*)?")}$`) : new RegExp(`(^|/)${re}(/.*)?$`);
}

export function stableId(file: string, line: number, algorithm: string, detector: string): string {
  return createHash("sha256").update(`${file}\0${line}\0${algorithm}\0${detector}`).digest("hex").slice(0, 16);
}

export function scan(rootIn: string, opts: ScanOptions = {}): ScanResult {
  const t0 = Date.now();
  const root = resolve(rootIn);
  if (!existsSync(root)) throw new Error(`no such path: ${rootIn}`);
  const ignoreFile = join(statSync(root).isDirectory() ? root : resolve(root, ".."), ".bastionignore");
  const patterns = [...(opts.ignore ?? []), ...(existsSync(ignoreFile) ? readFileSync(ignoreFile, "utf8").split(/\r?\n/).filter((l) => l.trim() && !l.startsWith("#")) : [])].map(globToRegExp);
  const dets = opts.detectors?.length ? DETECTORS.filter((d) => opts.detectors!.some((p) => d.name.startsWith(p))) : DETECTORS;
  const maxBytes = opts.maxFileBytes ?? MAX_BYTES;
  const findings: Finding[] = [];
  let scanned = 0;
  let skipped = 0;

  const visit = (abs: string, rel: string) => {
    const ext = extname(abs).toLowerCase();
    let bytes: Buffer;
    try {
      const st = statSync(abs);
      if (st.size > maxBytes) { skipped++; return; }
      bytes = readFileSync(abs);
    } catch { skipped++; return; }
    const head = bytes.subarray(0, 8000);
    if (head.includes(0) && !BINARY_OK.test(abs)) { skipped++; return; }
    scanned++;
    const text = bytes.toString("utf8");
    // Inline suppression: "bastion-ignore-file" in the first 10 lines skips the file; "bastion-ignore" on a line,
    // or alone on the line above, skips that line. Suppressions are visible in review, unlike a global ignore list.
    const lines = text.split(/\r?\n/);
    if (lines.slice(0, 10).some((l) => l.includes("bastion-ignore-file"))) return;
    const suppressed = (n: number) => n > 0 && (/bastion-ignore(?!-)/.test(lines[n - 1] ?? "") || /^\W*bastion-ignore(?!-)/.test((lines[n - 2] ?? "").trim()));
    for (const d of dets) {
      if (!d.applies(rel, ext)) continue;
      for (const raw of d.detect(text, rel, bytes)) {
        if (suppressed(raw.line)) continue;
        findings.push({ ...raw, file: rel, id: stableId(rel, raw.line, raw.algorithm, raw.detector) });
      }
    }
  };

  const walk = (dir: string) => {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const abs = join(dir, e.name);
      const rel = relative(root, abs).split(sep).join("/");
      if (patterns.some((p) => p.test(rel))) continue;
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(abs); }
      else if (e.isFile()) visit(abs, rel);
    }
  };

  if (statSync(root).isDirectory()) walk(root);
  else visit(root, relative(resolve(root, ".."), root).split(sep).join("/"));

  // One finding per (file, line, algorithm): the same match can come from two overlapping rules.
  const seen = new Set<string>();
  const unique = findings.filter((f) => { const k = `${f.file}\0${f.line}\0${f.algorithm}`; if (seen.has(k)) return false; seen.add(k); return true; });
  unique.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.algorithm.localeCompare(b.algorithm));
  return { tool: { name: "bastion", version: VERSION }, root, startedAt: new Date(t0).toISOString(), durationMs: Date.now() - t0, scannedFiles: scanned, skippedFiles: skipped, findings: unique };
}
