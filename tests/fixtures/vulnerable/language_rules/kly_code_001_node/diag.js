const child_process = require('child_process');

// Synthetic harmless fixture demonstrating dynamic execution with strengthening signals.
function runDiag(req) {
  const encoded = 'MSArIDE=';
  eval(Buffer.from(encoded, 'base64').toString('utf8'));
  child_process.exec('echo ' + req.query.msg, () => {});
}

module.exports = { runDiag };
