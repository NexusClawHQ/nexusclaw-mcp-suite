#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const PACKAGES = [
  { name: '@nexusclaw/mcp-sharefence-pii', slug: 'mcp-sharefence-pii' },
  { name: '@nexusclaw/mcp-hitl-write-gate', slug: 'mcp-hitl-write-gate' },
  { name: '@nexusclaw/mcp-rbac-warehouse-guard', slug: 'mcp-rbac-warehouse-guard' },
  { name: '@nexusclaw/mcp-structured-archive', slug: 'mcp-structured-archive' },
  { name: '@nexusclaw/mcp-digital-twin-replay', slug: 'mcp-digital-twin-replay' },
  { name: '@nexusclaw/mcp-shell-sandbox-guard', slug: 'mcp-shell-sandbox-guard' },
  { name: '@nexusclaw/mcp-browser-action-guard', slug: 'mcp-browser-action-guard' },
];

function parseTestCounts(output) {
  const matchTotal = /^# tests (\d+)/m.exec(output) || /tests (\d+)/.exec(output);
  const matchPass = /^# pass (\d+)/m.exec(output) || /pass (\d+)/.exec(output);
  const matchFail = /^# fail (\d+)/m.exec(output) || /fail (\d+)/.exec(output);
  return {
    total: matchTotal ? Number(matchTotal[1]) : 0,
    pass: matchPass ? Number(matchPass[1]) : 0,
    fail: matchFail ? Number(matchFail[1]) : 0,
  };
}

let allPassed = true;
let totalTests = 0;
let totalPassed = 0;

console.log('=== NexusClaw MCP Suite (7 Zero-Dep Servers) Verification ===\n');

for (const pkg of PACKAGES) {
  const pkgDir = path.join(ROOT, 'packages', pkg.slug);
  const pkgJsonPath = path.join(pkgDir, 'package.json');
  const manifestPath = path.join(ROOT, 'official-mcp-registry', `${pkg.slug}.server.json`);
  const testFile = path.join(pkgDir, 'test', 'server.test.mjs');

  const pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const binRel = typeof pkgJson.bin === 'string' ? pkgJson.bin : Object.values(pkgJson.bin || {})[0];
  const binFile = path.resolve(pkgDir, binRel);

  const depCount = Object.keys(pkgJson.dependencies || {}).length;
  const descLen = String(manifest.description || '').length;
  const manifestOk =
    depCount === 0 &&
    pkgJson.license === 'Apache-2.0' &&
    pkgJson.mcpName === manifest.name &&
    descLen > 0 &&
    descLen <= 100;

  const testRun = spawnSync(process.execPath, ['--test', '--test-reporter=tap', testFile], {
    cwd: pkgDir,
    encoding: 'utf8',
  });
  const combined = `${testRun.stdout || ''}\n${testRun.stderr || ''}`;
  const counts = parseTestCounts(combined);
  totalTests += counts.total;
  totalPassed += counts.pass;

  const verRun = spawnSync(process.execPath, [binFile, '--version'], { encoding: 'utf8' });
  const helpRun = spawnSync(process.execPath, [binFile, '--help'], { encoding: 'utf8' });
  const cliOk =
    verRun.status === 0 &&
    verRun.stdout.includes(pkg.name) &&
    helpRun.status === 0 &&
    helpRun.stdout.includes('stdio');

  const ok = manifestOk && cliOk && testRun.status === 0 && counts.fail === 0 && counts.pass > 0;
  if (!ok) {
    allPassed = false;
    console.error(combined);
  }
  console.log(
    `[${ok ? 'PASS' : 'FAIL'}] ${pkg.name}: ${counts.pass}/${counts.total} tests | CLI=${cliOk ? 'OK' : 'FAIL'} | manifest=${manifestOk ? 'OK' : 'FAIL'} (${manifest.name}, desc=${descLen}/100)`
  );
}

console.log(`\nSummary: ${totalPassed}/${totalTests} MCP tests passed across ${PACKAGES.length}/7 packages.`);
process.exit(allPassed ? 0 : 1);
