"use strict";

// Line coverage for src/ from V8's raw coverage data. Runs the unit tests with
// NODE_V8_COVERAGE, merges every process's data and prints per-file numbers.
// (Node's built-in --experimental-test-coverage report is empty on some setups.)

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { fileURLToPath } = require("node:url");

const ROOT = path.join(__dirname, "..");
const SRC = path.join(ROOT, "src");
const TARGETS = { [path.join(SRC, "background.js")]: 80 };
const LIB_TARGET = 95;

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "crosscheck-cov-"));
const tests = fs.readdirSync(path.join(__dirname, "unit")).filter((f) => f.endsWith(".test.js")).map((f) => path.join(__dirname, "unit", f));
const run = spawnSync(process.execPath, ["--test", ...tests], { env: { ...process.env, NODE_V8_COVERAGE: dir }, stdio: "inherit" });
if (run.status !== 0) {
  console.error("Unit tests failed; coverage not computed.");
  process.exit(run.status || 1);
}

function toPath(url) {
  if (url.startsWith("file://")) return fileURLToPath(url);
  return url;
}

// Per file: Uint32Array of max execution count per character, merged across runs.
const counts = new Map();
for (const file of fs.readdirSync(dir)) {
  const data = JSON.parse(fs.readFileSync(path.join(dir, file), "utf8"));
  for (const script of data.result) {
    const p = toPath(script.url);
    if (!p.startsWith(SRC + path.sep) || !p.endsWith(".js")) continue;
    const source = fs.readFileSync(p, "utf8");
    const paint = new Int32Array(source.length).fill(-1);
    // Larger ranges first so nested (more specific) blocks override them.
    const ranges = script.functions.flatMap((f) => f.ranges).sort((a, b) => (b.endOffset - b.startOffset) - (a.endOffset - a.startOffset));
    for (const r of ranges) paint.fill(r.count, r.startOffset, Math.min(r.endOffset, source.length));
    const merged = counts.get(p) || new Int32Array(source.length).fill(-1);
    for (let i = 0; i < source.length; i++) merged[i] = Math.max(merged[i], paint[i]);
    counts.set(p, merged);
  }
}

function isCode(line) {
  const t = line.trim();
  if (!t) return false;
  if (/^(\/\/|\/\*|\*)/.test(t)) return false;
  if (/^[})\];,]+$/.test(t)) return false;
  return true;
}

let failed = false;
const rows = [];
const files = [path.join(SRC, "background.js"), ...fs.readdirSync(path.join(SRC, "lib")).map((f) => path.join(SRC, "lib", f))];
for (const file of files) {
  const source = fs.readFileSync(file, "utf8");
  const paint = counts.get(file);
  const lines = source.split("\n");
  let offset = 0;
  let code = 0;
  let covered = 0;
  const uncovered = [];
  lines.forEach((line, i) => {
    if (isCode(line)) {
      code++;
      let hit = false;
      if (paint) {
        for (let c = 0; c < line.length; c++) {
          if (line[c].trim() && paint[offset + c] > 0) {
            hit = true;
            break;
          }
        }
      }
      if (hit) covered++;
      else uncovered.push(i + 1);
    }
    offset += line.length + 1;
  });
  const pct = code ? (covered / code) * 100 : 100;
  const target = TARGETS[file] || LIB_TARGET;
  if (pct < target) failed = true;
  rows.push({ file: path.relative(ROOT, file), pct, target, uncovered });
}

console.log("\nLine coverage (src/):");
for (const r of rows) {
  const flag = r.pct >= r.target ? "ok " : "LOW";
  const lines = r.uncovered.length ? `  uncovered: ${r.uncovered.slice(0, 25).join(",")}${r.uncovered.length > 25 ? ",…" : ""}` : "";
  console.log(`  ${flag} ${r.file.padEnd(26)} ${r.pct.toFixed(1).padStart(5)}%  (target ${r.target}%)${lines}`);
}
fs.rmSync(dir, { recursive: true, force: true });
process.exit(failed ? 1 : 0);
