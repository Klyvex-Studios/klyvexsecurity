#!/usr/bin/env node
// SPDX-License-Identifier: MPL-2.0
'use strict';

const {
  ShieldRuntime,
  UpdateClient,
  PACKAGE_NAME,
  PACKAGE_VERSION,
  DEFAULT_UPDATE_ENDPOINT,
} = require('../src/index');

function parseArgs(argv) {
  const args = argv.slice(2);
  const command = args[0] && !args[0].startsWith('-') ? args[0] : 'help';
  const flags = {
    json: false,
    apply: false,
    endpoint: null,
    allowInsecureLocalhost: false,
  };
  for (let i = command === 'help' && args[0] && args[0].startsWith('-') ? 0 : 1; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--json') flags.json = true;
    else if (arg === '--apply') flags.apply = true;
    else if (arg === '--allow-insecure-localhost') flags.allowInsecureLocalhost = true;
    else if (arg === '--endpoint' && i + 1 < args.length) {
      flags.endpoint = args[i + 1];
      i += 1;
    } else if (arg === '-h' || arg === '--help') {
      return { command: 'help', flags };
    } else if (arg === '-v' || arg === '--version') {
      return { command: 'version', flags };
    }
  }
  return { command, flags };
}

function emit(data, asJson, lines) {
  if (asJson) {
    process.stdout.write(`${JSON.stringify(data, null, 2)}\n`);
  } else {
    for (const line of lines) {
      process.stdout.write(`${line}\n`);
    }
  }
}

async function runCli(argv = process.argv) {
  const { command, flags } = parseArgs(argv);

  if (command === 'help') {
    const lines = [
      `${PACKAGE_NAME} v${PACKAGE_VERSION} — Klyvex Shield Runtime (Node.js)`,
      '',
      'Usage:',
      '  klyvex-security version [--json]',
      '  klyvex-security selftest [--json]',
      '  klyvex-security check-update [--endpoint <https-url>] [--json]',
      '  klyvex-security update [--apply] [--endpoint <https-url>] [--json]',
      '',
      `Default update endpoint: ${DEFAULT_UPDATE_ENDPOINT}`,
    ];
    emit({ package: PACKAGE_NAME, version: PACKAGE_VERSION, commands: ['version', 'selftest', 'check-update', 'update'] }, flags.json, lines);
    return 0;
  }

  if (command === 'version') {
    const data = {
      package: PACKAGE_NAME,
      version: PACKAGE_VERSION,
      node: process.version,
      update_endpoint: flags.endpoint || process.env.KLYVEX_UPDATE_ENDPOINT || DEFAULT_UPDATE_ENDPOINT,
    };
    emit(data, flags.json, [
      `${data.package} ${data.version} (Node ${data.node})`,
      `Update endpoint: ${data.update_endpoint}`,
    ]);
    return 0;
  }

  if (command === 'selftest') {
    const runtime = new ShieldRuntime({
      application_id: 'klyvex_selftest',
      hmac_key: 'klyvex-selftest-ephemeral-hmac-key-0001',
    });
    let lastResult = null;
    for (let i = 0; i < 5; i += 1) {
      lastResult = runtime.recordLoginFailure({
        source: '198.51.100.10',
        account: 'selftest@example.test',
        route: '/login',
        occurred_at: `2026-12-17T00:00:0${i}Z`,
        features: { password: 'MUST_BE_REDACTED_VALUE' },
      });
    }
    const serialized = JSON.stringify(lastResult);
    const leaked = serialized.includes('MUST_BE_REDACTED_VALUE') || serialized.includes('198.51.100.10');
    const ok = !leaked && lastResult.incident !== null && lastResult.incident.rule_ids.includes('KLY-RT-001');
    const summary = {
      ok,
      package: PACKAGE_NAME,
      version: PACKAGE_VERSION,
      incident_created: Boolean(lastResult.incident),
      risk_band: lastResult.risk.band,
      redaction_verified: !leaked,
    };
    emit(summary, flags.json, [
      `Klyvex Shield selftest: ${ok ? 'PASS' : 'FAIL'}`,
      `Incident created: ${summary.incident_created} (risk band: ${summary.risk_band})`,
      `Privacy redaction verified: ${summary.redaction_verified}`,
    ]);
    return ok ? 0 : 1;
  }

  if (command === 'check-update') {
    const client = new UpdateClient({
      endpoint: flags.endpoint || undefined,
      allowInsecureLocalhost: flags.allowInsecureLocalhost,
    });
    const result = await client.checkUpdate();
    emit(result, flags.json, [
      `Package: ${result.package}`,
      `Installed: ${result.current_version} | Latest: ${result.latest_version} (${result.status})`,
      `Source: ${result.source} (${result.endpoint})`,
      result.update_command ? `Run: ${result.update_command}` : 'Already up to date.',
    ]);
    return 0;
  }

  if (command === 'update') {
    const client = new UpdateClient({
      endpoint: flags.endpoint || undefined,
      allowInsecureLocalhost: flags.allowInsecureLocalhost,
    });
    const result = await client.applyUpdate({ dryRun: !flags.apply });
    emit(result, flags.json, [
      `Status: ${result.status} (${result.current_version} -> ${result.target_version})`,
      result.command
        ? (result.dry_run
          ? `Dry run — re-run with --apply or execute: ${result.command}`
          : `Executed: ${result.command}`)
        : 'No update required.',
    ]);
    return 0;
  }

  process.stderr.write(`Unknown command: ${command}. Run 'klyvex-security --help'.\n`);
  return 2;
}

if (require.main === module) {
  runCli(process.argv).then(
    (code) => process.exit(code),
    (err) => {
      process.stderr.write(`klyvex-security error: ${err.message}\n`);
      process.exit(1);
    }
  );
}

module.exports = { runCli, parseArgs };
