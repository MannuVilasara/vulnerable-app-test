const express = require('express');
const mysql = require('mysql');

const app = express();
app.use(express.json());

// VULNERABILITY 1: SQL Injection - This is addressed in other vulnerabilities, but the connection itself
// should use environment variables.
const db = mysql.createConnection({
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD, // FIXED VULNERABILITY 2: Hardcoded credentials replaced with environment variable
  database: process.env.DB_DATABASE || 'users_db',
});

// VULNERABILITY 3: SQL Injection in login (now fixed with parameterized query) and INPUT_VALIDATION added
app.post('/login', (req, res) => {
  const { username, password } = req.body;

  // INPUT_VALIDATION: Validate username and password
  if (!username || typeof username !== 'string' || username.trim() === '') {
    return res.status(400).json({ error: 'Username is required and must be a string.' });
  }
  if (!password || typeof password !== 'string' || password.trim() === '') {
    return res.status(400).json({ error: 'Password is required and must be a string.' });
  }
  if (username.length < 3 || username.length > 50) {
    return res.status(400).json({ error: 'Username must be between 3 and 50 characters.' });
  }
  if (password.length < 6 || password.length > 100) {
    return res.status(400).json({ error: 'Password must be between 6 and 100 characters.' });
  }

  // FIXED SQL_INJECTION: Replaced direct string concatenation with parameterized query
  const query = 'SELECT * FROM users WHERE username = ? AND password = ?';

  db.query(query, [username, password], (err, results) => {
    if (err) {
      console.error('Database error during login:', err);
      return res.status(500).json({ error: 'Database error' });
    }

    if (results.length > 0) {
      // VULNERABILITY 4: Sending sensitive data in response - Sanitizing user object before sending
      const user = { ...results[0] };
      delete user.password; // Remove password before sending
      res.json({ success: true, user: user });
    } else {
      res.json({ success: false, message: 'Invalid credentials' });
    }
  });
});

// VULNERABILITY 5: Missing input validation and SQL injection (both fixed)
app.get('/user/:id', (req, res) => {
  // INPUT_VALIDATION: Validate userId
  const userId = parseInt(req.params.id, 10);
  if (isNaN(userId) || userId <= 0) {
    return res.status(400).json({ error: 'Invalid user ID. Must be a positive integer.' });
  }

  // FIXED SQL_INJECTION: Replaced direct string concatenation with parameterized query
  const query = 'SELECT * FROM users WHERE id = ?';

  db.query(query, [userId], (err, results) => {
    if (err) {
      console.error('Database error fetching user:', err);
      return res.status(500).json({ error: 'Database error' });
    }
    if (results.length === 0) {
      return res.status(404).json({ error: 'User not found' });
    }
    // Remove sensitive data like password before sending
    const user = { ...results[0] };
    delete user.password;
    res.json(user);
  });
});

// VULNERABILITY 6: No authentication check (not fixed, as it's not INPUT_VALIDATION) and SQL injection (fixed)
app.delete('/user/:id', (req, res) => {
  // INPUT_VALIDATION: Validate userId
  const userId = parseInt(req.params.id, 10);
  if (isNaN(userId) || userId <= 0) {
    return res.status(400).json({ error: 'Invalid user ID. Must be a positive integer.' });
  }

  // FIXED SQL_INJECTION: Replaced direct string concatenation with parameterized query
  const query = 'DELETE FROM users WHERE id = ?';

  db.query(query, [userId], (err, results) => {
    if (err) {
      console.error('Database error deleting user:', err);
      return res.status(500).json({ error: 'Database error' });
    }
    if (results.affectedRows === 0) {
      return res.status(404).json({ error: 'User not found' });
    }
    res.json({ message: 'User deleted successfully' });
  });
});

// VULNERABILITY 7: Eval usage (Remote Code Execution) - INPUT_VALIDATION added, eval() remains (as fixing eval is not INPUT_VALIDATION)
app.post('/calculate', (req, res) => {
  const { expression } = req.body;

  // INPUT_VALIDATION: Validate expression
  if (!expression || typeof expression !== 'string' || expression.trim() === '') {
    return res.status(400).json({ error: 'Expression is required and must be a non-empty string.' });
  }

  // DANGEROUS: eval() remains as fixing UNSAFE_EVAL is not the requested issue type (INPUT_VALIDATION).
  // A proper fix for UNSAFE_EVAL would replace eval() with a safe math parser or remove it.
  try {
    const result = eval(expression);
    res.json({ result });
  } catch (error) {
    res.status(400).json({ error: 'Invalid expression' });
  }
});

// VULNERABILITY 8: Missing CORS protection and security headers (not fixed, as it's not INPUT_VALIDATION)
app.listen(3000, () => {
  console.log('Server running on port 3000');
  console.log('Warning: This app contains intentional vulnerabilities for testing!');
});

module.exports = app;