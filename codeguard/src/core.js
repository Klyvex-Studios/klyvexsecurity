// SPDX-License-Identifier: MPL-2.0
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const SEVERITIES = Object.freeze(['informational', 'low', 'medium', 'high', 'critical']);
const PROJECT_MARKERS = Object.freeze(['.klyvex.json', 'package.json', 'composer.json', '.git']);

class CliError extends Error {
  constructor(message, code = 2) {
    super(message);
    this.name = 'CliError';
    this.code = code;
  }
}

function isDirectory(directory) {
  try {
    return fs.statSync(directory).isDirectory();
  } catch {
    return false;
  }
}

function discoverRoot(start) {
  const origin = path.resolve(start);
  if (!isDirectory(origin)) {
    throw new CliError('Project root must be an existing directory.');
  }

  let current = origin;
  while (true) {
    if (PROJECT_MARKERS.some((marker) => fs.existsSync(path.join(current, marker)))) {
      return current;
    }
    const parent = path.dirname(current);
    if (parent === current) {
      return origin;
    }
    current = parent;
  }
}

function loadConfig(root) {
  const filename = path.join(root, '.klyvex.json');
  const defaults = { version: 1, failOn: 'high' };
  if (!fs.existsSync(filename)) {
    return defaults;
  }
  if (!fs.statSync(filename).isFile()) {
    throw new CliError('.klyvex.json must be a regular file.');
  }

  let config;
  try {
    config = JSON.parse(fs.readFileSync(filename, 'utf8'));
  } catch {
    throw new CliError('.klyvex.json must contain valid JSON.');
  }

  if (config === null || typeof config !== 'object' || Array.isArray(config)) {
    throw new CliError('.klyvex.json must contain a JSON object.');
  }
  if (Object.keys(config).some((key) => !['version', 'failOn'].includes(key))) {
    throw new CliError('.klyvex.json contains unsupported configuration keys.');
  }
  if (config.version !== 1) {
    throw new CliError('.klyvex.json requires version: 1.');
  }
  if (config.failOn !== undefined && !SEVERITIES.includes(config.failOn)) {
    throw new CliError('.klyvex.json failOn must be a supported severity.');
  }
  return { version: 1, failOn: config.failOn || defaults.failOn };
}

function gitCommand(directory, args) {
  const result = spawnSync('git', ['-C', directory, ...args], {
    encoding: 'utf8',
    timeout: 5000,
    maxBuffer: 8 * 1024 * 1024,
    windowsHide: true
  });
  // Never echo git stderr: it may contain project-specific or sensitive paths.
  return result.error || result.status !== 0 ? null : result.stdout;
}

function detectGitRoot(root) {
  const output = gitCommand(root, ['rev-parse', '--show-toplevel']);
  return output === null || !output.trim() ? null : path.resolve(output.trim());
}

function getStagedPaths(root, gitRoot) {
  if (!gitRoot) {
    throw new CliError('Staged mode requires a Git working tree.');
  }
  const output = gitCommand(gitRoot, ['diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z', '--']);
  if (output === null) {
    throw new CliError('Unable to read the Git staging index.');
  }
  const paths = output.split('\0').filter(Boolean).map((name) => {
    const relative = path.relative(root, path.resolve(gitRoot, name));
    return relative;
  }).filter((name) => name && name !== '..' && !name.startsWith('..' + path.sep) && !path.isAbsolute(name));
  return [...new Set(paths)].sort();
}

module.exports = { CliError, SEVERITIES, discoverRoot, loadConfig, detectGitRoot, getStagedPaths };
