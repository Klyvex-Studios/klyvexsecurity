const express = require('express');
const app = express();

app.post('/login', (req, res) => {
  req.session.userId = 'synthetic-user-1';
  res.json({ ok: true });
});

app.post('/logout', (req, res) => {
  delete req.session.userId;
  res.json({ ok: true });
});
