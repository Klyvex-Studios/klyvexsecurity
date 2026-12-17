// SPDX-License-Identifier: MPL-2.0
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const execFileAsync = promisify(execFile);

const {
  UpdateClient,
  parseSemver,
  compareSemver,
  validateEndpointUrl,
  PACKAGE_NAME,
  PACKAGE_VERSION,
} = require('../src/index');

const CLI_PATH = path.resolve(__dirname, '../bin/klyvex-security.cjs');

function startLoopbackServer(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((res) => server.close(res)),
      });
    });
    server.on('error', reject);
  });
}

test('SemVer parsing and ordering handles release, prerelease, and rejects injection', () => {
  assert.equal(compareSemver('0.2.0', '0.1.0'), 1);
  assert.equal(compareSemver('0.1.0', '0.1.0'), 0);
  assert.equal(compareSemver('0.1.0', '0.1.0-rc.1'), 1);
  assert.equal(compareSemver('0.1.0-alpha.1', '0.1.0-beta.1'), -1);
  assert.equal(parseSemver('v1.2.3').raw, '1.2.3');
  assert.throws(() => parseSemver('0.1.0; rm -rf /'), /Invalid SemVer/);
  assert.throws(() => parseSemver('latest'), /Invalid SemVer/);
});

test('validateEndpointUrl enforces HTTPS and blocks embedded credentials', () => {
  assert.equal(
    validateEndpointUrl('https://github.com/Klyvex-Studios/klyvexsecurity/releases/latest/download/manifest.json').protocol,
    'https:'
  );
  assert.throws(() => validateEndpointUrl('http://example.com/manifest.json'), /HTTPS/);
  assert.throws(() => validateEndpointUrl('http://127.0.0.1:8080/manifest.json'), /HTTPS/);
  assert.equal(
    validateEndpointUrl('http://127.0.0.1:8080/manifest.json', { allowInsecureLocalhost: true }).hostname,
    '127.0.0.1'
  );
  assert.throws(() => validateEndpointUrl('https://user:pass@example.com/manifest.json'), /credentials/);
});

test('UpdateClient detects update_available from loopback manifest endpoint and builds safe dry-run command', async () => {
  const srv = await startLoopbackServer((req, res) => {
    if (req.url === '/manifest.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        schema_version: '0.1.0',
        release_tag: 'v0.2.0',
        release_notes_url: 'https://github.com/Klyvex-Studios/klyvexsecurity/releases/tag/v0.2.0',
        packages: {
          npm: { name: PACKAGE_NAME, version: '0.2.0' },
        },
        intelligence: {
          version: '2026.12.20.1',
          sha256: 'a'.repeat(64),
          advisory_count: 12,
        },
      }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  try {
    const client = new UpdateClient({
      currentVersion: '0.1.0',
      endpoint: `${srv.baseUrl}/manifest.json`,
      fallbackEndpoint: `${srv.baseUrl}/npm-latest`,
      allowInsecureLocalhost: true,
    });
    const check = await client.checkUpdate();
    assert.equal(check.status, 'update_available');
    assert.equal(check.source, 'manifest');
    assert.equal(check.latest_version, '0.2.0');
    assert.equal(check.update_command, `npm install ${PACKAGE_NAME}@0.2.0`);
    assert.equal(check.intelligence.version, '2026.12.20.1');

    const dry = await client.applyUpdate({ dryRun: true });
    assert.equal(dry.applied, false);
    assert.equal(dry.dry_run, true);
    assert.equal(dry.command, `npm install ${PACKAGE_NAME}@0.2.0`);
  } finally {
    await srv.close();
  }
});

test('UpdateClient falls back to npm registry endpoint when primary manifest is unavailable', async () => {
  const srv = await startLoopbackServer((req, res) => {
    if (req.url === '/manifest.json') {
      res.writeHead(503);
      res.end('unavailable');
      return;
    }
    if (req.url === '/npm-latest') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ name: PACKAGE_NAME, version: '0.1.0' }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  try {
    const client = new UpdateClient({
      currentVersion: '0.1.0',
      endpoint: `${srv.baseUrl}/manifest.json`,
      fallbackEndpoint: `${srv.baseUrl}/npm-latest`,
      allowInsecureLocalhost: true,
    });
    const check = await client.checkUpdate();
    assert.equal(check.status, 'up_to_date');
    assert.equal(check.source, 'npm_registry');
    assert.equal(check.update_command, null);
  } finally {
    await srv.close();
  }
});

test('CLI supports version, selftest, check-update, and dry-run update', async () => {
  const { stdout: verRaw } = await execFileAsync(process.execPath, [CLI_PATH, 'version', '--json'], { encoding: 'utf8' });
  const verOut = JSON.parse(verRaw);
  assert.equal(verOut.package, PACKAGE_NAME);
  assert.equal(verOut.version, PACKAGE_VERSION);

  const { stdout: selfRaw } = await execFileAsync(process.execPath, [CLI_PATH, 'selftest', '--json'], { encoding: 'utf8' });
  const selfOut = JSON.parse(selfRaw);
  assert.equal(selfOut.ok, true);
  assert.equal(selfOut.incident_created, true);
  assert.equal(selfOut.redaction_verified, true);

  const srv = await startLoopbackServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      packages: { npm: { name: PACKAGE_NAME, version: '0.3.0' } },
      release_notes_url: 'https://github.com/Klyvex-Studios/klyvexsecurity/releases/tag/v0.3.0',
    }));
  });
  try {
    const { stdout: updRaw } = await execFileAsync(
      process.execPath,
      [CLI_PATH, 'update', '--endpoint', `${srv.baseUrl}/manifest.json`, '--allow-insecure-localhost', '--json'],
      { encoding: 'utf8' }
    );
    const updOut = JSON.parse(updRaw);
    assert.equal(updOut.dry_run, true);
    assert.equal(updOut.target_version, '0.3.0');
    assert.equal(updOut.command, `npm install ${PACKAGE_NAME}@0.3.0`);
  } finally {
    await srv.close();
  }
});
