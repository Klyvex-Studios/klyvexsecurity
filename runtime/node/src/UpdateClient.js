// SPDX-License-Identifier: MPL-2.0
'use strict';

const http = require('node:http');
const https = require('node:https');
const { spawnSync } = require('node:child_process');
const pkg = require('../package.json');

const PACKAGE_NAME = pkg.name || 'klyvex-security';
const PACKAGE_VERSION = pkg.version || '0.1.0';
const DEFAULT_UPDATE_ENDPOINT =
  'https://github.com/Klyvex-Studios/klyvexsecurity/releases/latest/download/manifest.json';
const NPM_REGISTRY_ENDPOINT = `https://registry.npmjs.org/${PACKAGE_NAME}/latest`;
const MAX_RESPONSE_BYTES = 256 * 1024;
const MAX_REDIRECTS = 3;
const DEFAULT_TIMEOUT_MS = 5000;

const SEMVER_RE = /^([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z.-]+))?$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

function parseSemver(version) {
  if (typeof version !== 'string') {
    throw new Error('Version must be a string.');
  }
  const trimmed = version.trim().replace(/^v/, '');
  const match = SEMVER_RE.exec(trimmed);
  if (!match) {
    throw new Error(`Invalid SemVer string: ${version}`);
  }
  return {
    raw: trimmed,
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] ? match[4].split('.') : [],
  };
}

function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  for (const key of ['major', 'minor', 'patch']) {
    if (pa[key] !== pb[key]) {
      return pa[key] > pb[key] ? 1 : -1;
    }
  }
  if (pa.prerelease.length === 0 && pb.prerelease.length === 0) {
    return 0;
  }
  if (pa.prerelease.length === 0) {
    return 1;
  }
  if (pb.prerelease.length === 0) {
    return -1;
  }
  const len = Math.max(pa.prerelease.length, pb.prerelease.length);
  for (let i = 0; i < len; i += 1) {
    if (i >= pa.prerelease.length) return -1;
    if (i >= pb.prerelease.length) return 1;
    const ai = pa.prerelease[i];
    const bi = pb.prerelease[i];
    if (ai === bi) continue;
    const aNum = /^[0-9]+$/.test(ai);
    const bNum = /^[0-9]+$/.test(bi);
    if (aNum && bNum) {
      return Number(ai) > Number(bi) ? 1 : -1;
    }
    if (aNum !== bNum) {
      return aNum ? -1 : 1;
    }
    return ai > bi ? 1 : -1;
  }
  return 0;
}

function validateEndpointUrl(urlString, { allowInsecureLocalhost = false } = {}) {
  if (typeof urlString !== 'string' || urlString.trim() === '') {
    throw new Error('Update endpoint URL must be a non-empty string.');
  }
  let parsed;
  try {
    parsed = new URL(urlString.trim());
  } catch {
    throw new Error('Invalid update endpoint URL.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Update endpoint URL must not embed credentials.');
  }
  const isHttps = parsed.protocol === 'https:';
  const isLoopbackHttp =
    allowInsecureLocalhost === true &&
    parsed.protocol === 'http:' &&
    LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  if (!isHttps && !isLoopbackHttp) {
    throw new Error('Update endpoint must use HTTPS.');
  }
  return parsed;
}

function fetchJsonBounded(
  urlString,
  { timeoutMs = DEFAULT_TIMEOUT_MS, allowInsecureLocalhost = false, maxBytes = MAX_RESPONSE_BYTES } = {},
  redirectsRemaining = MAX_REDIRECTS
) {
  const parsed = validateEndpointUrl(urlString, { allowInsecureLocalhost });
  const transport = parsed.protocol === 'https:' ? https : http;

  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      if (err) reject(err);
      else resolve(value);
    };

    const req = transport.request(
      parsed,
      {
        method: 'GET',
        headers: {
          Accept: 'application/json',
          'User-Agent': `${PACKAGE_NAME}/${PACKAGE_VERSION}`,
        },
      },
      (res) => {
        const status = res.statusCode || 0;
        if ([301, 302, 303, 307, 308].includes(status) && res.headers.location) {
          res.resume();
          if (redirectsRemaining <= 0) {
            finish(new Error('Too many redirects while querying update endpoint.'));
            return;
          }
          let nextUrl;
          try {
            nextUrl = new URL(res.headers.location, parsed).toString();
          } catch {
            finish(new Error('Invalid redirect location from update endpoint.'));
            return;
          }
          fetchJsonBounded(
            nextUrl,
            { timeoutMs, allowInsecureLocalhost, maxBytes },
            redirectsRemaining - 1
          ).then(
            (data) => finish(null, data),
            (err) => finish(err)
          );
          return;
        }

        if (status < 200 || status >= 300) {
          res.resume();
          finish(new Error(`Update endpoint returned HTTP ${status}.`));
          return;
        }

        const chunks = [];
        let total = 0;
        res.on('data', (chunk) => {
          total += chunk.length;
          if (total > maxBytes) {
            req.destroy();
            finish(new Error('Update endpoint response exceeded size limit.'));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          try {
            const raw = Buffer.concat(chunks).toString('utf8');
            const data = JSON.parse(raw);
            if (!data || typeof data !== 'object' || Array.isArray(data)) {
              finish(new Error('Update endpoint did not return a JSON object.'));
              return;
            }
            finish(null, data);
          } catch {
            finish(new Error('Update endpoint returned malformed JSON.'));
          }
        });
        res.on('error', (err) => finish(err));
      }
    );

    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error('Update endpoint request timed out.'));
    });
    req.on('error', (err) => finish(err));
    req.end();
  });
}

function extractFromManifest(payload) {
  const npmEntry = payload && payload.packages && payload.packages.npm;
  if (!npmEntry || typeof npmEntry !== 'object' || typeof npmEntry.version !== 'string') {
    throw new Error('Update manifest missing packages.npm.version.');
  }
  const latestVersion = parseSemver(npmEntry.version).raw;
  let intelligence = null;
  if (payload.intelligence && typeof payload.intelligence === 'object') {
    const sha = typeof payload.intelligence.sha256 === 'string' ? payload.intelligence.sha256 : null;
    if (sha !== null && !SHA256_RE.test(sha)) {
      throw new Error('Update manifest contains invalid intelligence SHA-256.');
    }
    intelligence = {
      version: typeof payload.intelligence.version === 'string' ? payload.intelligence.version : null,
      sha256: sha,
      advisory_count:
        typeof payload.intelligence.advisory_count === 'number'
          ? payload.intelligence.advisory_count
          : null,
    };
  }
  return {
    latestVersion,
    releaseNotesUrl:
      typeof payload.release_notes_url === 'string' ? payload.release_notes_url : null,
    intelligence,
  };
}

function extractFromNpmRegistry(payload) {
  if (!payload || typeof payload.version !== 'string') {
    throw new Error('npm registry response missing version.');
  }
  return {
    latestVersion: parseSemver(payload.version).raw,
    releaseNotesUrl: `https://www.npmjs.com/package/${PACKAGE_NAME}`,
    intelligence: null,
  };
}

class UpdateClient {
  constructor({
    currentVersion = PACKAGE_VERSION,
    endpoint = process.env.KLYVEX_UPDATE_ENDPOINT || DEFAULT_UPDATE_ENDPOINT,
    fallbackEndpoint = NPM_REGISTRY_ENDPOINT,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    allowInsecureLocalhost = false,
    fetcher = null,
  } = {}) {
    this.packageName = PACKAGE_NAME;
    this.currentVersion = parseSemver(currentVersion).raw;
    this.endpoint = validateEndpointUrl(endpoint, { allowInsecureLocalhost }).toString();
    this.fallbackEndpoint = fallbackEndpoint
      ? validateEndpointUrl(fallbackEndpoint, { allowInsecureLocalhost }).toString()
      : null;
    this.timeoutMs = timeoutMs;
    this.allowInsecureLocalhost = Boolean(allowInsecureLocalhost);
    this.fetcher =
      fetcher ||
      ((url) =>
        fetchJsonBounded(url, {
          timeoutMs: this.timeoutMs,
          allowInsecureLocalhost: this.allowInsecureLocalhost,
        }));
  }

  buildUpdateCommand(targetVersion) {
    const clean = parseSemver(targetVersion).raw;
    return ['npm', 'install', `${this.packageName}@${clean}`];
  }

  async checkUpdate() {
    const checkedAt = new Date().toISOString();
    let parsed = null;
    let source = 'manifest';
    let usedEndpoint = this.endpoint;
    let primaryError = null;

    try {
      const payload = await this.fetcher(this.endpoint);
      parsed = extractFromManifest(payload);
    } catch (err) {
      primaryError = err;
    }

    if (!parsed && this.fallbackEndpoint) {
      try {
        const payload = await this.fetcher(this.fallbackEndpoint);
        parsed = extractFromNpmRegistry(payload);
        source = 'npm_registry';
        usedEndpoint = this.fallbackEndpoint;
      } catch (fallbackErr) {
        throw new Error(
          `Update check failed (primary: ${primaryError.message}; fallback: ${fallbackErr.message})`
        );
      }
    } else if (!parsed) {
      throw primaryError;
    }

    const cmp = compareSemver(parsed.latestVersion, this.currentVersion);
    const updateAvailable = cmp > 0;
    const cmdParts = this.buildUpdateCommand(parsed.latestVersion);

    return {
      status: updateAvailable ? 'update_available' : 'up_to_date',
      package: this.packageName,
      current_version: this.currentVersion,
      latest_version: parsed.latestVersion,
      source,
      endpoint: usedEndpoint,
      intelligence: parsed.intelligence,
      release_notes_url: parsed.releaseNotesUrl,
      update_command: updateAvailable ? cmdParts.join(' ') : null,
      checked_at: checkedAt,
    };
  }

  async applyUpdate({ dryRun = true, cwd = process.cwd(), targetVersion = null } = {}) {
    let target = targetVersion;
    let check = null;
    if (target === null) {
      check = await this.checkUpdate();
      if (check.status !== 'update_available') {
        return {
          applied: false,
          dry_run: Boolean(dryRun),
          status: 'up_to_date',
          current_version: this.currentVersion,
          target_version: check.latest_version,
          command: null,
        };
      }
      target = check.latest_version;
    }
    const cleanTarget = parseSemver(target).raw;
    const argv = this.buildUpdateCommand(cleanTarget);

    if (dryRun) {
      return {
        applied: false,
        dry_run: true,
        status: 'update_available',
        current_version: this.currentVersion,
        target_version: cleanTarget,
        command: argv.join(' '),
        argv,
      };
    }

    const npmBin = process.platform === 'win32' ? 'npm.cmd' : 'npm';
    const result = spawnSync(npmBin, argv.slice(1), {
      cwd,
      shell: false,
      encoding: 'utf8',
      stdio: 'pipe',
    });
    if (result.error) {
      throw new Error(`Failed to execute npm update: ${result.error.message}`);
    }
    if (result.status !== 0) {
      throw new Error(`npm update exited with code ${result.status}`);
    }
    return {
      applied: true,
      dry_run: false,
      status: 'updated',
      current_version: this.currentVersion,
      target_version: cleanTarget,
      command: argv.join(' '),
      argv,
    };
  }
}

module.exports = {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  DEFAULT_UPDATE_ENDPOINT,
  NPM_REGISTRY_ENDPOINT,
  MAX_RESPONSE_BYTES,
  parseSemver,
  compareSemver,
  validateEndpointUrl,
  fetchJsonBounded,
  UpdateClient,
};
