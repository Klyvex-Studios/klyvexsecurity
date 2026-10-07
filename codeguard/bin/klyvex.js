#!/usr/bin/env node
// SPDX-License-Identifier: MPL-2.0
'use strict';

const { main } = require('../src/cli.js');

process.exitCode = main(process.argv.slice(2), {
  cwd: process.cwd(),
  stdout: process.stdout,
  stderr: process.stderr
});
