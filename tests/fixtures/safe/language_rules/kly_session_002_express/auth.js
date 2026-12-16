const express = require('express');
const app = express();

app.post('/login', (req, res) => {
  req.session.regenerate(() => {
    req.session.userId = 'synthetic-user-1';
    res.json({ ok: true });
  });
});

app.post('/logout', (req, res) => {
  req.session.destroy(() => {
    res.json({ ok: true });
  });
});
