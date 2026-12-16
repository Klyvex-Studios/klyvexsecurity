const fs = require('fs');
const path = require('path');

const BASE_DIR = '/var/data/reports';

function serveReport(req, res) {
  const target = path.join(BASE_DIR, req.query.name);
  fs.readFile(target, 'utf8', (err, data) => {
    res.status(err ? 404 : 200).json({ data });
  });
}

function sendAsset(req, res) {
  res.sendFile(req.params.file);
}

module.exports = { serveReport, sendAsset };
