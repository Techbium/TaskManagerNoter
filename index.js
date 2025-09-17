const express = require('express');
const app = express();
const sqlite3 = require('sqlite3').verbose();
const db = new sqlite3.Database('./database.db'); // Creates file-based DB
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const cors = require('cors');
require('dotenv').config();

app.use(express.json());
app.use(cors());

// Create tables (run once or on startup)
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT)`);
  db.run(`CREATE TABLE IF NOT EXISTS tasks (id INTEGER PRIMARY KEY, title TEXT, description TEXT, status TEXT, user_id INTEGER)`);
});


//User registeration
app.post('/register', async (req, res) => {
  const { username, password } = req.body;
  const hashed = await bcrypt.hash(password, 10); //hashed password
  db.run('INSERT INTO users (username, password) VALUES (?, ?)', [username, hashed], (err) => {
    if (err) return res.status(400).json({ error: 'User exists' });
    res.status(201).json({ message: 'User created' });
  });
});


//User Login
app.post('/login', (req, res) => {
  const { username, password } = req.body;
  db.get('SELECT * FROM users WHERE username = ?', [username], async (err, user) => {
    if (err || !user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: '1h' });
    res.json({ token });
  });
});


//Auth Middleware
const authMiddleware = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.userId = decoded.id;
    next();
  } catch (e) {
    res.status(403).json({ error: 'Invalid token' });
  }
};


//GET /tasks: Fetch user's tasks.
app.get('/tasks', authMiddleware, (req, res) => {
  db.all('SELECT * FROM tasks WHERE user_id = ?', [req.userId], (err, tasks) => {
    if (err) return res.status(500).json({ error: 'DB error' });
    res.json(tasks);
  });
});


app.post('/tasks', authMiddleware, (req, res) => {
  const { title, description, status } = req.body;
  if (!title || !status) return res.status(400).json({ error: 'Title and status are required' });

  const validStatuses = ['To Do', 'In Progress', 'Done'];
  if (!validStatuses.includes(status)) {
    return res.status(400).json({ error: 'Invalid status' });
  }
db.run(
    'INSERT INTO tasks (title, description, status, user_id) VALUES (?, ?, ?, ?)',
    [title, description || '', status, req.userId],
    function (err) {
      if (err) return res.status(500).json({ error: 'Database error' });
      res.status(201).json({
        id: this.lastID,
        title,
        description: description || '',
        status,
        user_id: req.userId,
      });
    }
  );
});


// PUT /tasks/:id: Update a task
app.put('/tasks/:id', authMiddleware, (req, res) => {
  const { id } = req.params;
  const { title, description, status } = req.body;

  // Validate inputs
  if (!title && !description && !status) {
    return res.status(400).json({ error: 'At least one field (title, description, or status) is required' });
  }

  const validStatuses = ['To Do', 'In Progress', 'Done'];
  if (status && !validStatuses.includes(status)) {
    return res.status(400).json({ error: 'Invalid status' });
  }
  // Check if task exists and belongs to the user
  db.get('SELECT * FROM tasks WHERE id = ? AND user_id = ?', [id, req.userId], (err, task) => {
    if (err) return res.status(500).json({ error: 'Database error' });
    if (!task) return res.status(404).json({ error: 'Task not found or unauthorized' });

    // Update fields that are provided
    const updates = {};
    if (title) updates.title = title;
    if (description !== undefined) updates.description = description;
    if (status) updates.status = status;

    db.run(
      'UPDATE tasks SET title = ?, description = ?, status = ? WHERE id = ? AND user_id = ?',
      [updates.title || task.title, updates.description !== undefined ? updates.description : task.description, updates.status || task.status, id, req.userId],
      (err) => {
        if (err) return res.status(500).json({ error: 'Database error' });
        res.json({ id, title: updates.title || task.title, description: updates.description !== undefined ? updates.description : task.description, status: updates.status || task.status, user_id: req.userId });
      }
    );
  });
});

// DELETE /tasks/:id: Delete a task
app.delete('/tasks/:id', authMiddleware, (req, res) => {
  const { id } = req.params;
  db.get('SELECT * FROM tasks WHERE id = ? AND user_id = ?', [id, req.userId], (err, task) => {
    if (err) return res.status(500).json({ error: 'Database error' });
    if (!task) return res.status(404).json({ error: 'Task not found or unauthorized' });

    db.run('DELETE FROM tasks WHERE id = ? AND user_id = ?', [id, req.userId], (err) => {
      if (err) return res.status(500).json({ error: 'Database error' });
      res.json({ message: 'Task deleted' });
    });
  });
});

// Start server
app.listen(5000, () => console.log('Server running...'));