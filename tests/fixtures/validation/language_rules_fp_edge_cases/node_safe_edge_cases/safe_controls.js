// SPDX-License-Identifier: MPL-2.0
// Synthetic false-positive regression fixture: safe Node.js controls.

const fs = require('fs');
const path = require('path');

// Commented-out dangerous sinks must never trigger findings:
// res.send(req.query.q);
// db.query("SELECT * FROM users WHERE name = '" + req.body.name + "'");

// RegExp.prototype.exec must not be confused with child_process.exec (KLY-CODE-001).
function extractSlug(input) {
  const matcher = /^([a-z0-9-]+)$/i;
  const match = matcher.exec(String(input || ''));
  return match ? match[1] : null;
}

// Parameterized SQL query (safe against KLY-SQL-001).
async function lookupOrder(db, req) {
  const orderId = req.params.id;
  return db.query('SELECT id, total FROM orders WHERE id = $1', [orderId]);
}

// Resolved-path containment check (safe against KLY-FILE-002).
function readAllowedReport(req, baseDir) {
  const safeBase = path.resolve(baseDir);
  const target = path.resolve(safeBase, path.basename(String(req.query.file || 'summary.txt')));
  if (!target.startsWith(safeBase + path.sep)) {
    throw new Error('Blocked path outside base directory');
  }
  return fs.readFileSync(target, 'utf8');
}

// Dev-environment guarded session cookie option (safe against KLY-SESSION-001).
function buildCookieOptions() {
  const isProd = process.env.NODE_ENV === 'production';
  return {
    cookie: {
      httpOnly: true,
      sameSite: 'strict',
      secure: isProd,
    },
  };
}

module.exports = {
  extractSlug,
  lookupOrder,
  readAllowedReport,
  buildCookieOptions,
};
