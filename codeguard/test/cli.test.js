// SPDX-License-Identifier: MPL-2.0
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { main } = require('../src/cli.js');
const { discoverRoot, getStagedPaths } = require('../src/core.js');

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'klyvex-cli-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, 'package.json'), '{"name":"synthetic-app"}\n');
  return root;
}

function invoke(argv, cwd, options) {
  let stdout = '';
  let stderr = '';
  const code = main(argv, {
    cwd,
    stdout: { write: (s) => { stdout += s; } },
    stderr: { write: (s) => { stderr += s; } }
  }, options);
  return { code, stdout, stderr };
}

test('help and invalid commands have deterministic exit codes', (t) => {
  const root = fixture(t);
  assert.equal(invoke(['--help'], root).code, 0);
  assert.equal(invoke(['unknown'], root).code, 2);
  assert.equal(invoke(['scan', '--bogus'], root).code, 2);
  assert.equal(invoke(['scan', '--root'], root).code, 2);
  assert.equal(invoke(['dev'], root).code, 2);
});

test('root discovery uses nearest project marker', (t) => {
  const root = fixture(t);
  const nested = path.join(root, 'a', 'b');
  fs.mkdirSync(nested, { recursive: true });
  assert.equal(discoverRoot(nested), root);
});

test('scan reports no scanner coverage, not a security pass', (t) => {
  const root = fixture(t);
  const first = invoke(['scan', '--json'], root);
  const second = invoke(['scan', '--json'], root);
  assert.equal(first.code, 0);
  assert.equal(first.stdout, second.stdout);
  const report = JSON.parse(first.stdout);
  assert.equal(report.mode, 'scan');
  assert.equal(report.coverage, 'no_detection_scanners_registered');
  assert.deepEqual(report.findings, []);
  assert.deepEqual(report.scanners_executed, []);
  assert.equal(report.files_considered, null);
  assert.equal(invoke(['scan'], root).stdout.includes('COVERAGE WARNING'), true);
});

test('CI emits JSON even without --json and never claims coverage', (t) => {
  const root = fixture(t);
  const result = invoke(['ci'], root);
  assert.equal(result.code, 0);
  assert.equal(JSON.parse(result.stdout).coverage, 'no_detection_scanners_registered');
});

test('configuration is strict and errors do not leak raw JSON', (t) => {
  const root = fixture(t);
  const configPath = path.join(root, '.klyvex.json');
  fs.writeFileSync(configPath, '{"version":1,"failOn":"medium"}');
  assert.equal(invoke(['scan'], root).code, 0);
  fs.writeFileSync(configPath, '{"version":1,"unknown":"secret-value"}');
  const bad = invoke(['scan'], root);
  assert.equal(bad.code, 2);
  assert.equal(bad.stderr.includes('secret-value'), false);
  fs.writeFileSync(configPath, '{"version":1,"failOn":"extreme"}');
  assert.equal(invoke(['scan'], root).code, 2);
  fs.writeFileSync(configPath, '{invalid');
  assert.equal(invoke(['scan'], root).code, 2);
});

test('registry aggregates, deduplicates and sorts findings; policy exit is stable', (t) => {
  const root = fixture(t);
  const make = (id, severity, rule) => ({
    schema_version: '0.1.0', finding_id: id, rule_id: rule,
    rule_version: '0.1.0', title: 'Synthetic fixture', severity,
    confidence: 'confirmed', scope: 'codeguard',
    evidence: [{ type: 'synthetic', summary: 'Safe synthetic evidence', redacted: true }],
    created_at: '2026-01-01T00:00:00Z'
  });
  const scanners = [
    { id: 'synthetic-a', run: () => [make('low-1', 'low', 'KLY-GIT-001'), make('high-1', 'high', 'KLY-GIT-002')] },
    { id: 'synthetic-b', run: () => [make('high-1', 'high', 'KLY-GIT-002')] }
  ];
  const result = invoke(['ci'], root, { scanners });
  assert.equal(result.code, 1);
  const report = JSON.parse(result.stdout);
  assert.deepEqual(report.findings.map((f) => f.finding_id), ['high-1', 'low-1']);
  assert.deepEqual(report.scanners_executed, ['synthetic-a', 'synthetic-b']);
  fs.writeFileSync(path.join(root, '.klyvex.json'), '{"version":1,"failOn":"critical"}');
  assert.equal(invoke(['ci'], root, { scanners }).code, 0);
  assert.equal(invoke(['ci'], root, { scanners: [{ id: 'bad', run: () => 'invalid' }] }).code, 3);
});

test('staged requires Git and counts staged files without printing filenames', (t) => {
  const root = fixture(t);
  assert.equal(invoke(['staged'], root).code, 2);
  const hasGit = spawnSync('git', ['--version'], { encoding: 'utf8' }).status === 0;
  if (!hasGit) return t.skip('git executable not installed');
  assert.equal(spawnSync('git', ['init', '--quiet', root]).status, 0);
  fs.writeFileSync(path.join(root, 'synthetic-fixture.txt'), 'harmless synthetic data\n');
  assert.equal(spawnSync('git', ['-C', root, 'add', 'synthetic-fixture.txt']).status, 0);
  assert.deepEqual(getStagedPaths(root, root), ['synthetic-fixture.txt']);
  const result = invoke(['staged', '--json'], root);
  assert.equal(result.code, 0);
  const report = JSON.parse(result.stdout);
  assert.equal(report.files_considered, 1);
  assert.equal(result.stdout.includes('synthetic-fixture.txt'), false);
});
