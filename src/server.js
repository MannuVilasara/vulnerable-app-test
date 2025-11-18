const express = require('express');
const mysql = require('mysql');

const app = express();

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Max-Age', '86400');
  if (req.method === 'OPTIONS') {
    return res.sendStatus(200);
  }
  next();
});

app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-XSS-Protection', '1; mode=block');
    res.setHeader('Content-Security-Policy', "default-src 'self'");
    next();
});

app.use(express.json());

const db = mysql.createConnection({
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD,
  database: process.env.DB_DATABASE || 'users_db',
});

app.post('/login', (req, res) => {
  const { username, password } = req.body;

  if (!username || !password || typeof username !== 'string' || typeof password !== 'string' || username.length < 3 || password.length < 6) {
    return res.status(400).json({ error: 'Invalid username or password format. Username must be at least 3 characters, password at least 6.' });
  }

  const query = 'SELECT id, username FROM users WHERE username = ? AND password = ?';
  db.query(query, [username, password], (err, results) => {
    if (err) {
      console.error('Database error during login:', err);
      return res.status(500).json({ error: 'Authentication failed due to a server error.' });
    }

    if (results.length > 0) {
      res.json({ success: true, user: results[0] });
    } else {
      res.status(401).json({ success: false, message: 'Invalid credentials' });
    }
  });
});

app.get('/user/:id', (req, res) => {
  const userId = req.params.id;

  if (!userId || isNaN(userId) || parseInt(userId) <= 0) {
    return res.status(400).json({ error: 'Invalid user ID format. Must be a positive integer.' });
  }

  const query = 'SELECT id, username FROM users WHERE id = ?';
  db.query(query, [parseInt(userId)], (err, results) => {
    if (err) {
      console.error('Database error fetching user:', err);
      return res.status(500).json({ error: 'Failed to retrieve user data.' });
    }
    if (results.length === 0) {
        return res.status(404).json({ message: 'User not found.' });
    }
    res.json(results[0]);
  });
});

app.delete('/user/:id', (req, res) => {
  const userId = req.params.id;

  if (!userId || isNaN(userId) || parseInt(userId) <= 0) {
    return res.status(400).json({ error: 'Invalid user ID format. Must be a positive integer.' });
  }

  const query = 'DELETE FROM users WHERE id = ?';
  db.query(query, [parseInt(userId)], (err, results) => {
    if (err) {
      console.error('Database error deleting user:', err);
      return res.status(500).json({ error: 'Failed to delete user.' });
    }
    if (results.affectedRows === 0) {
        return res.status(404).json({ message: 'User not found.' });
    }
    res.json({ message: 'User deleted successfully' });
  });
});

app.post('/calculate', (req, res) => {
  res.status(501).json({ error: 'Calculation functionality is disabled for security reasons. Not implemented safely.' });
});

app.listen(3000, () => {
  console.log('Server running on port 3000');
  console.log('Warning: This app contained intentional vulnerabilities for testing. Now some are fixed!');
});

module.exports = app;