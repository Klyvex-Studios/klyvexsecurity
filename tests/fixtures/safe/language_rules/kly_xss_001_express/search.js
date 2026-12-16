const express = require('express');
const app = express();

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, '');
}

app.get('/search', (req, res) => {
  res.json({ query: req.query.q });
});

app.get('/preview', (req, res) => {
  res.send(escapeHtml(req.query.q));
});
