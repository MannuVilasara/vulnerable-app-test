require('dotenv').config();
const express = require('express');
const mysql = require('mysql');
const { body, param, validationResult } = require('express-validator');

const app = express();
app.use(express.json());

const db = mysql.createConnection({
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || 'users_db',
});

db.connect(err => {
  if (err) {
    console.error('Error connecting to the database:', err.stack);
    return;
  }
  console.log('Connected to database as id ' + db.threadId);
});

app.post('/login', [
  body('username').notEmpty().withMessage('Username is required').isString().trim().escape(),
  body('password').notEmpty().withMessage('Password is required').isString().trim().escape(),
], (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }

  const { username, password } = req.body;

  const query = 'SELECT id, username FROM users WHERE username = ? AND password = ?';
  db.query(query, [username, password], (err, results) => {
    if (err) {
      console.error('Database error during login:', err);
      return res.status(500).json({ error: 'Database error' });
    }

    if (results.length > 0) {
      res.json({ success: true, message: 'Login successful' });
    } else {
      res.status(401).json({ success: false, message: 'Invalid credentials' });
    }
  });
});

app.get('/user/:id', [
  param('id').isInt({ min: 1 }).withMessage('User ID must be a positive integer'),
], (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }

  const userId = req.params.id;

  const query = 'SELECT id, username FROM users WHERE id = ?';
  db.query(query, [userId], (err, results) => {
    if (err) {
      console.error('Database error fetching user:', err);
      return res.status(500).json({ error: 'Database error' });
    }
    if (results.length === 0) {
        return res.status(404).json({ message: 'User not found' });
    }
    res.json(results[0]);
  });
});

app.delete('/user/:id', [
  param('id').isInt({ min: 1 }).withMessage('User ID must be a positive integer'),
], (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }

  // In a real application, authentication and authorization middleware would be added here.

  const userId = req.params.id;

  const query = 'DELETE FROM users WHERE id = ?';
  db.query(query, [userId], (err, results) => {
    if (err) {
      console.error('Database error deleting user:', err);
      return res.status(500).json({ error: 'Database error' });
    }
    if (results.affectedRows === 0) {
        return res.status(404).json({ message: 'User not found' });
    }
    res.json({ message: 'User deleted successfully' });
  });
});

app.post('/calculate', [
  body('expression')
    .notEmpty().withMessage('Expression is required')
    .isString().withMessage('Expression must be a string')
    .matches(/^[0-9+\-*/().\s]+$/).withMessage('Expression contains invalid characters')
], (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }

  const { expression } = req.body;

  try {
    const result = new Function('return ' + expression)();
    res.json({ result });
  } catch (error) {
    console.error('Calculation error:', error);
    res.status(400).json({ error: 'Invalid expression or calculation error' });
  }
});

app.listen(3000, () => {
  console.log('Server running on port 3000');
});

module.exports = app;