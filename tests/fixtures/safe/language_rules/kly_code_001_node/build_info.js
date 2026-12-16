const { execSync } = require('child_process');

// Benign constant build-info command with no untrusted input or obfuscation.
function currentCommit() {
  return execSync('git rev-parse --short HEAD', { encoding: 'utf8' }).trim();
}

module.exports = { currentCommit };
