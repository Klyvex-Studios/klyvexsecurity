const express = require('express');
const app = express();

app.post('/login', (req, res) => {
  res.json({ ok: true });
});

app.post('/admin/users', (req, res) => {
  res.json({ ok: true });
});
