// SPDX-License-Identifier: MPL-2.0
'use strict';

const path = require('node:path');
const { CliError, discoverRoot, loadConfig, detectGitRoot, getStagedPaths } = require('./core.js');
const { SCANNERS, collectFindings, meetsThreshold } = require('./scanners.js');

const HELP = [
  'Klyvex CodeGuard v0.1 CLI skeleton (no detection scanners enabled)',
  'Usage: klyvex <scan|staged|ci|dev> [--root DIRECTORY] [--json]',
  '  scan     Discover project and run registered scanners (none yet).',
  '  staged   Limit scan context to files staged in Git.',
  '  ci       Emit stable JSON for automation; exit 1 on policy findings.',
  '  dev      Reserved for incremental watch mode (issue #6).',
  '  --root   Override automatic project-root discovery.',
  '  --json   Emit JSON instead of human-readable output.',
  '  --help   Display this help.',
  'Exit codes: 0 no policy findings, 1 policy findings, 2 usage/config error, 3 internal error.',
  'WARNING: zero findings with zero scanners does NOT establish security.'
].join('\n') + '\n';

function parseArgs(argv) {
  let mode = null;
  let root = null;
  let json = false;
  let help = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      help = true;
    } else if (arg === '--json') {
      if (json) throw new CliError('Duplicate --json option.');
      json = true;
    } else if (arg === '--root') {
      if (root !== null || !argv[i + 1] || argv[i + 1].startsWith('--')) {
        throw new CliError('--root requires exactly one directory argument.');
      }
      root = argv[++i];
    } else if (!arg.startsWith('-') && mode === null) {
      mode = arg;
    } else {
      throw new CliError('Unknown or repeated argument. Use --help.');
    }
  }
  if (!help && !['scan', 'staged', 'ci', 'dev'].includes(mode)) {
    throw new CliError('A supported command is required. Use --help.');
  }
  return { mode, root, json, help };
}

function main(argv, io = {}, options = {}) {
  const stdout = io.stdout || process.stdout;
  const stderr = io.stderr || process.stderr;
  try {
    const args = parseArgs(argv);
    if (args.help) {
      stdout.write(HELP);
      return 0;
    }
    if (args.mode === 'dev') {
      throw new CliError('Development watch mode is not implemented yet (issue #6).');
    }

    const cwd = io.cwd || process.cwd();
    const root = discoverRoot(args.root ? path.resolve(cwd, args.root) : cwd);
    const config = loadConfig(root);
    const gitRoot = detectGitRoot(root);
    const files = args.mode === 'staged' ? getStagedPaths(root, gitRoot) : null;
    const { findings, scanners_executed } = collectFindings(
      { root, mode: args.mode, gitRoot, files, config },
      options.scanners || SCANNERS
    );

    // Never claim coverage from an empty scanner registry.
    const report = {
      schema_version: '0.1.0',
      mode: args.mode,
      project: path.basename(root),
      git_repository: gitRoot !== null,
      files_considered: files === null ? null : files.length,
      scanners_executed,
      findings,
      coverage: scanners_executed.length ? 'registered_scanners_only' : 'no_detection_scanners_registered'
    };

    if (args.json || args.mode === 'ci') {
      stdout.write(JSON.stringify(report, null, 2) + '\n');
    } else {
      stdout.write('Klyvex CodeGuard | ' + args.mode + ' | project: ' + report.project + '\n');
      stdout.write('Git repository: ' + (report.git_repository ? 'yes' : 'no') + '\n');
      if (files !== null) stdout.write('Staged files considered: ' + files.length + '\n');
      stdout.write('Scanners executed: ' + scanners_executed.length + '\n');
      stdout.write('Findings: ' + findings.length + '\n');
      for (const finding of findings) {
        stdout.write('[' + finding.severity + '] ' + finding.rule_id + ': ' + finding.title + '\n');
      }
      if (!scanners_executed.length) {
        stdout.write('COVERAGE WARNING: No detection scanners registered; no security assurance.\n');
      }
    }
    return findings.some((finding) => meetsThreshold(finding, config.failOn)) ? 1 : 0;
  } catch (error) {
    if (error instanceof CliError) {
      stderr.write('Klyvex: ' + error.message + '\n');
      return error.code;
    }
    stderr.write('Klyvex: Unexpected internal error (details suppressed).\n');
    return 3;
  }
}

module.exports = { main, parseArgs, HELP };
