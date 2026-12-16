const express = require('express');
const session = require('express-session');
const { doubleCsrf } = require('csrf-csrf');

const app = express();
const { doubleCsrfProtection } = doubleCsrf({});

app.use(session({
  secret: process.env.SESSION_SIGNING_KEY,
  resave: false,
  saveUninitialized: false,
  cookie: { secure: true, httpOnly: true, sameSite: 'lax' },
}));
app.use(doubleCsrfProtection);

app.post('/account/email', (req, res) => {
  res.json({ updated: true });
});
