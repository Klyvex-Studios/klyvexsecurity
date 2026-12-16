const http = require('http');

// Generic Node HTTP server with no recognized framework.
const server = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ status: 'ok' }));
});

module.exports = { server };
