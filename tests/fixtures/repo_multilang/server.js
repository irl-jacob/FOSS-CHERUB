// tests/fixtures/repo_multilang/server.js
// Node.js Express server with XSS vulnerability

const express = require('express');
const app = express();

app.get('/profile', (req, res) => {
    const username = req.query.username;
    // VULNERABILITY: Reflected XSS - unsanitized user input rendered directly
    res.send('<h1>Welcome, ' + username + '</h1>');
});

app.get('/profile-safe', (req, res) => {
    const username = req.query.username;
    // SAFE: Escaped output prevents XSS
    const escaped = username.replace(/</g, '&lt;').replace(/>/g, '&gt;');
    res.send('<h1>Welcome, ' + escaped + '</h1>');
});

module.exports = app;