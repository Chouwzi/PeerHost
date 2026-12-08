#!/usr/bin/env node
/**
 * Automated design, CSP, bundle-budget, emoji, XSS, and WCAG 2.1 contrast verifier
 * for the PeerHost VPS Admin Dashboard SPA.
 */

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendDir = path.resolve(__dirname, "..");
const srcDir = path.join(frontendDir, "src");
const staticDir = path.resolve(frontendDir, "..", "src", "peerhost", "server", "static");

const MAX_GZIP_BYTES = 100 * 1024; // Hard gate: < 100 KB gzipped JS+CSS
const TARGET_GZIP_BYTES = 55 * 1024; // Target: <= 55 KB gzipped

let failures = 0;

function pass(msg) {
  console.log(`[PASS] ${msg}`);
}

function fail(msg) {
  failures += 1;
  console.error(`[FAIL] ${msg}`);
}

function walkFiles(dir, exts = null) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full, exts));
    } else if (!exts || exts.includes(path.extname(entry.name).toLowerCase())) {
      out.push(full);
    }
  }
  return out;
}

/* -------------------------------------------------------------------------- */
/* 1. Bundle size check (JS + CSS gzipped < 100 KB)                           */
/* -------------------------------------------------------------------------- */
const builtFiles = walkFiles(staticDir);
if (builtFiles.length === 0) {
  fail(`Built bundle missing in ${staticDir}. Run npm run build first.`);
} else {
  let rawTotal = 0;
  let gzTotal = 0;
  console.log("\nBundle breakdown (src/peerhost/server/static/):");
  for (const file of builtFiles.sort()) {
    const rel = path.relative(staticDir, file);
    const buf = fs.readFileSync(file);
    const gz = zlib.gzipSync(buf, { level: 9 }).length;
    console.log(
      `  ${rel.padEnd(36)} raw ${(buf.length / 1024).toFixed(2).padStart(7)} KB | gz ${(gz / 1024).toFixed(2).padStart(6)} KB`,
    );
    const ext = path.extname(file).toLowerCase();
    if (ext === ".js" || ext === ".css") {
      rawTotal += buf.length;
      gzTotal += gz;
    }
  }
  const summary = `Total JS+CSS: ${(rawTotal / 1024).toFixed(2)} KB raw, ${(gzTotal / 1024).toFixed(2)} KB gz (${gzTotal} B)`;
  if (gzTotal < MAX_GZIP_BYTES) {
    const note = gzTotal <= TARGET_GZIP_BYTES ? "within <= 55 KB target" : "above 55 KB soft target";
    pass(`${summary} (< 100 KB gate, ${note})`);
  } else {
    fail(`${summary} exceeds 100 KB gzipped gate!`);
  }
}

/* -------------------------------------------------------------------------- */
/* 2. Zero Unicode emojis anywhere in source, HTML, DESIGN.md, and built HTML */
/* -------------------------------------------------------------------------- */
const emojiRe =
  /[\p{Extended_Pictographic}\u{1F1E6}-\u{1F1FF}\u{2600}-\u{27BF}\u{FE0F}\u{200D}]/gu;
const scanTargets = [
  ...walkFiles(srcDir, [".ts", ".tsx", ".css", ".html", ".svg"]),
  path.join(frontendDir, "index.html"),
  path.join(frontendDir, "DESIGN.md"),
  ...walkFiles(staticDir, [".html", ".js", ".css"]),
].filter((f) => fs.existsSync(f));

const emojiHits = [];
for (const file of scanTargets) {
  const text = fs.readFileSync(file, "utf8");
  const matches = text.match(emojiRe);
  if (matches && matches.length > 0) {
    emojiHits.push(`${path.relative(frontendDir, file)}: ${matches.length} match(es)`);
  }
}
if (emojiHits.length === 0) {
  pass(`Unicode emoji scan: 0 matches across ${scanTargets.length} files`);
} else {
  fail(`Unicode emoji scan found matches:\n  ${emojiHits.join("\n  ")}`);
}

/* -------------------------------------------------------------------------- */
/* 3. Zero unsafe DOM / eval sinks in frontend/src                            */
/* -------------------------------------------------------------------------- */
const unsafeSinkRe =
  /\b(dangerouslySetInnerHTML|innerHTML|outerHTML|insertAdjacentHTML)\b|document\.write\s*\(|\beval\s*\(|new\s+Function\s*\(/g;
const srcCodeFiles = walkFiles(srcDir, [".ts", ".tsx"]);
const sinkHits = [];
for (const file of srcCodeFiles) {
  const text = fs.readFileSync(file, "utf8");
  let m;
  unsafeSinkRe.lastIndex = 0;
  while ((m = unsafeSinkRe.exec(text)) !== null) {
    const line = text.slice(0, m.index).split("\n").length;
    sinkHits.push(`${path.relative(frontendDir, file)}:${line} (${m[0]})`);
  }
}
if (sinkHits.length === 0) {
  pass(`Unsafe DOM/eval sink scan: 0 matches across ${srcCodeFiles.length} source files`);
} else {
  fail(`Unsafe DOM/eval sinks detected:\n  ${sinkHits.join("\n  ")}`);
}

/* -------------------------------------------------------------------------- */
/* 4. Zero inline style= attributes (strict style-src 'self' CSP)             */
/* -------------------------------------------------------------------------- */
const inlineStyleFiles = [
  ...walkFiles(srcDir, [".tsx"]),
  path.join(frontendDir, "index.html"),
  ...walkFiles(staticDir, [".html"]),
].filter((f) => fs.existsSync(f));

const inlineStyleRe = /\bstyle\s*=\s*[{"']/g;
const inlineStyleHits = [];
for (const file of inlineStyleFiles) {
  const text = fs.readFileSync(file, "utf8");
  let m;
  inlineStyleRe.lastIndex = 0;
  while ((m = inlineStyleRe.exec(text)) !== null) {
    const line = text.slice(0, m.index).split("\n").length;
    inlineStyleHits.push(`${path.relative(frontendDir, file)}:${line}`);
  }
}
if (inlineStyleHits.length === 0) {
  pass(`Strict CSP inline style= scan: 0 matches across ${inlineStyleFiles.length} TSX/HTML files`);
} else {
  fail(`Inline style= attribute detected:\n  ${inlineStyleHits.join("\n  ")}`);
}

/* -------------------------------------------------------------------------- */
/* 4b. Zero inline <script> or <style> tags in built HTML (strict CSP)        */
/* -------------------------------------------------------------------------- */
const builtHtmlFiles = walkFiles(staticDir, [".html"]);
const inlineTagHits = [];
for (const file of builtHtmlFiles) {
  const html = fs.readFileSync(file, "utf8");
  if (/<style\b/i.test(html)) {
    inlineTagHits.push(`${path.relative(frontendDir, file)}: <style> tag`);
  }
  const scriptRe = /<script\b([^>]*)>/gi;
  let sm;
  while ((sm = scriptRe.exec(html)) !== null) {
    if (!/\bsrc\s*=/i.test(sm[1] ?? "")) {
      inlineTagHits.push(`${path.relative(frontendDir, file)}: inline <script>`);
    }
  }
}
if (inlineTagHits.length === 0) {
  pass(`Strict CSP inline <script>/<style> scan: 0 matches in ${builtHtmlFiles.length} built HTML file(s)`);
} else {
  fail(`Inline <script>/<style> detected:\n  ${inlineTagHits.join("\n  ")}`);
}

/* -------------------------------------------------------------------------- */
/* 5. Anthropic frontend-design copy tells scan (middle-dot, trailing arrow)  */
/* -------------------------------------------------------------------------- */
const copyTellRe = /[\u00B7\u2192]/g;
const copyTellHits = [];
for (const file of srcCodeFiles) {
  const text = fs.readFileSync(file, "utf8");
  const matches = text.match(copyTellRe);
  if (matches) {
    copyTellHits.push(`${path.relative(frontendDir, file)}: ${matches.length} match(es)`);
  }
}
if (copyTellHits.length === 0) {
  pass("Typography copy-tell scan: 0 middle-dot or arrow glyphs in frontend/src");
} else {
  fail(`Typography copy-tell matches:\n  ${copyTellHits.join("\n  ")}`);
}

/* -------------------------------------------------------------------------- */
/* 6. WCAG 2.1 contrast verification parsed directly from tokens.css          */
/* -------------------------------------------------------------------------- */
function parseHexTokens(block) {
  const out = {};
  const re = /(--[a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{6})\b/g;
  let m;
  while ((m = re.exec(block)) !== null) {
    out[m[1]] = m[2].toUpperCase();
  }
  return out;
}

function relLum(hex) {
  const r = Number.parseInt(hex.slice(1, 3), 16) / 255;
  const g = Number.parseInt(hex.slice(3, 5), 16) / 255;
  const b = Number.parseInt(hex.slice(5, 7), 16) / 255;
  const lin = (c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

function contrast(a, b) {
  const la = relLum(a);
  const lb = relLum(b);
  const hi = Math.max(la, lb);
  const lo = Math.min(la, lb);
  return (hi + 0.05) / (lo + 0.05);
}

const tokensCss = fs.readFileSync(path.join(srcDir, "styles", "tokens.css"), "utf8");
const lightBlock = /:root\s*\{([\s\S]*?)\n\}/.exec(tokensCss)?.[1] ?? "";
const darkBlock = /:root\[data-theme="dark"\]\s*\{([\s\S]*?)\n\}/.exec(tokensCss)?.[1] ?? "";
const light = parseHexTokens(lightBlock);
const dark = parseHexTokens(darkBlock);

const checks = [
  ["--fg-primary", "--bg-canvas", 13.5],
  ["--fg-primary", "--bg-surface", 13.5],
  ["--fg-primary", "--bg-subtle", 13.5],
  ["--fg-primary", "--bg-sunken", 13.5],
  ["--fg-secondary", "--bg-canvas", 7.0],
  ["--fg-secondary", "--bg-surface", 7.0],
  ["--fg-secondary", "--bg-subtle", 7.0],
  ["--fg-muted", "--bg-canvas", 5.19],
  ["--fg-muted", "--bg-surface", 5.19],
  ["--fg-muted", "--bg-subtle", 5.19],
  ["--fg-muted", "--bg-sunken", 5.19],
  ["--border-control", "--bg-canvas", 3.23],
  ["--border-control", "--bg-surface", 3.23],
  ["--border-control", "--bg-subtle", 3.23],
  ["--border-strong", "--bg-surface", 5.0],
  ["--cta-fg", "--cta-bg", 14.0],
  ["--accent-fg", "--accent", 7.27],
  ["--accent", "--bg-surface", 7.27],
  ["--accent", "--bg-canvas", 6.8],
  ["--accent-text", "--accent-soft", 7.5],
  ["--focus-ring", "--bg-subtle", 6.3],
  ["--ok-fg", "--ok-solid", 6.7],
  ["--ok-text", "--ok-soft", 7.4],
  ["--warn-fg", "--warn-solid", 6.7],
  ["--warn-text", "--warn-soft", 7.6],
  ["--danger-fg", "--danger-solid", 6.37],
  ["--danger-text", "--danger-soft", 7.1],
  ["--info-fg", "--info-solid", 6.9],
  ["--info-text", "--info-soft", 7.9],
  ["--console-fg", "--console-bg", 15.0],
  ["--console-muted", "--console-bg", 6.8],
];

let checkedPairs = 0;
let contrastFails = 0;
for (const [modeName, map] of [
  ["light", light],
  ["dark", dark],
]) {
  for (const [fgKey, bgKey, minRatio] of checks) {
    const fg = map[fgKey];
    const bg = map[bgKey];
    if (!fg || !bg) {
      fail(`WCAG [${modeName}] missing token ${fgKey} or ${bgKey}`);
      contrastFails += 1;
      continue;
    }
    const r = contrast(fg, bg);
    const rounded = Number(r.toFixed(2));
    checkedPairs += 1;
    if (rounded < minRatio) {
      fail(
        `WCAG [${modeName}] ${fgKey} (${fg}) on ${bgKey} (${bg}) = ${r.toFixed(2)}:1 < ${minRatio}:1`,
      );
      contrastFails += 1;
    }
  }
}

if (contrastFails === 0) {
  pass(`WCAG 2.1 contrast matrix: ${checkedPairs}/${checkedPairs} light + dark pairs PASS`);
}

if (failures > 0) {
  console.error(`\nVerification FAILED with ${failures} issue(s).`);
  process.exit(1);
}
console.log("\nAll design, CSP, security, and bundle checks PASSED.");
