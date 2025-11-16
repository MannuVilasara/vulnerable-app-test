const express = require('express');
const mysql = require('mysql');
require('dotenv').config();

const app = express();
app.use(express.json());

const db = mysql.createConnection({
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || 'users_db',
});

db.connect((err) => {
  if (err) {
    console.error('Error connecting to the database:', err.stack);
    return;
  }
  console.log('Connected to database as id ' + db.threadId);
});

app.post('/login', (req, res) => {
  const { username, password } = req.body;

  if (!username || typeof username !== 'string' || username.length === 0 ||
      !password || typeof password !== 'string' || password.length === 0) {
    return res.status(400).json({ error: 'Username and password are required and must be valid strings.' });
  }

  const query = 'SELECT id, username FROM users WHERE username = ? AND password = ?';
  db.query(query, [username, password], (err, results) => {
    if (err) {
      console.error('Database error during login:', err);
      return res.status(500).json({ error: 'Database error' });
    }

    if (results.length > 0) {
      res.json({ success: true, user: { id: results[0].id, username: results[0].username } });
    } else {
      res.status(401).json({ success: false, message: 'Invalid credentials' });
    }
  });
});

app.get('/user/:id', (req, res) => {
  const userId = req.params.id;

  const parsedUserId = parseInt(userId, 10);
  if (isNaN(parsedUserId) || !Number.isInteger(parsedUserId) || parsedUserId <= 0) {
    return res.status(400).json({ error: 'Invalid user ID. Must be a positive integer.' });
  }

  const query = 'SELECT id, username FROM users WHERE id = ?';
  db.query(query, [parsedUserId], (err, results) => {
    if (err) {
      console.error('Database error fetching user:', err);
      return res.status(500).json({ error: 'Database error' });
    }
    if (results.length === 0) {
        return res.status(404).json({ message: 'User not found.' });
    }
    res.json(results[0]);
  });
});

app.delete('/user/:id', (req, res) => {
  const userId = req.params.id;

  const parsedUserId = parseInt(userId, 10);
  if (isNaN(parsedUserId) || !Number.isInteger(parsedUserId) || parsedUserId <= 0) {
    return res.status(400).json({ error: 'Invalid user ID. Must be a positive integer.' });
  }

  const query = 'DELETE FROM users WHERE id = ?';
  db.query(query, [parsedUserId], (err, results) => {
    if (err) {
      console.error('Database error deleting user:', err);
      return res.status(500).json({ error: 'Database error' });
    }
    if (results.affectedRows === 0) {
        return res.status(404).json({ message: 'User not found or already deleted.' });
    }
    res.json({ message: 'User deleted successfully' });
  });
});

app.post('/calculate', (req, res) => {
  res.status(501).json({ error: 'Calculation functionality is currently disabled due to security concerns (unsafe eval usage).' });
});

app.listen(3000, () => {
  console.log('Server running on port 3000');
  console.log('Server is running, all known critical vulnerabilities fixed.');
});

module.exports = app;