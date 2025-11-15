const express = require('express');
const mysql = require('mysql');

const app = express();
app.use(express.json());

const db = mysql.createConnection({
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD,
  database: process.env.DB_DATABASE || 'users_db',
});

app.post('/login', (req, res) => {
  const { username, password } = req.body;

  if (!username || !password || typeof username !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: 'Username and password are required and must be strings.' });
  }

  const query = 'SELECT id, username FROM users WHERE username = ? AND password = ?';
  db.query(query, [username, password], (err, results) => {
    if (err) {
      console.error('Database error during login:', err);
      return res.status(500).json({ error: 'Authentication failed due to a server error.' });
    }

    if (results.length > 0) {
      const user = results[0];
      res.json({ success: true, user: { id: user.id, username: user.username } });
    } else {
      res.status(401).json({ success: false, message: 'Invalid credentials' });
    }
  });
});

app.get('/user/:id', (req, res) => {
  const userId = req.params.id;

  const userIdNum = parseInt(userId, 10);
  if (isNaN(userIdNum) || userIdNum <= 0) {
    return res.status(400).json({ error: 'Invalid user ID. Must be a positive integer.' });
  }

  const query = 'SELECT id, username FROM users WHERE id = ?';
  db.query(query, [userIdNum], (err, results) => {
    if (err) {
      console.error('Database error retrieving user:', err);
      return res.status(500).json({ error: 'Database error' });
    }
    if (results.length === 0) {
        return res.status(404).json({ message: 'User not found' });
    }
    res.json(results[0]);
  });
});

app.delete('/user/:id', (req, res) => {
  const userId = req.params.id;

  const userIdNum = parseInt(userId, 10);
  if (isNaN(userIdNum) || userIdNum <= 0) {
    return res.status(400).json({ error: 'Invalid user ID. Must be a positive integer.' });
  }

  const query = 'DELETE FROM users WHERE id = ?';
  db.query(query, [userIdNum], (err, results) => {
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

// The /calculate endpoint, which used eval(), has been removed as it cannot be safely fixed
// with JSON.parse() and implementing a secure arithmetic parser is beyond the scope of a simple fix.

app.listen(3000, () => {
  console.log('Server running on port 3000');
});

module.exports = app;