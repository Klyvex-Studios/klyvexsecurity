const fs = require('fs');
const path = require('path');

const BASE_DIR = path.resolve('/var/data/reports');

function serveReport(req, res) {
  const resolved = path.resolve(BASE_DIR, String(req.query.name || ''));
  if (!resolved.startsWith(BASE_DIR + path.sep)) {
    res.status(400).json({ error: 'Invalid path' });
    return;
  }
  fs.readFile(resolved, 'utf8', (err, data) => {
    res.status(err ? 404 : 200).json({ data });
  });
}

module.exports = { serveReport };
