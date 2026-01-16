// ================== IMPORTS ==================
const express = require('express');
const bcrypt = require('bcrypt');
const pool = require('./db');
require('dotenv').config();
const jwt = require('jsonwebtoken');
const cors = require("cors");
const adminRoutes = require('./routes/admin.routes');

// ✅ IMPORT MIDDLEWARE FROM FILES
const authMiddleware = require('./middleware/auth');
const roleMiddleware = require('./middleware/role');

// ================== APP SETUP ==================
const app = express();
app.use(express.json());
app.use(cors());
app.use('/admin', adminRoutes);


// ================== ROUTES ==================

// Health check
app.get('/', (req, res) => {
  res.send('Backend is running ✅');
});
app.get("/api/test", (req, res) => {
  res.json({
    status: "ok",
    message: "API working",
  });
});
app.get("/api/test", (req, res) => {
  res.json({
    status: "ok",
    message: "API working",
  });
});

// ================== LOGIN ==================
app.post('/login', async (req, res) => {
  const { username, password } = req.body;

  try {
    const result = await pool.query(
      `
      SELECT u.id, u.username, u.password_hash, r.name AS role
      FROM users u
      JOIN user_roles ur ON u.id = ur.user_id
      JOIN roles r ON r.id = ur.role_id
      WHERE u.username = $1
      `,
      [username]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    const user = result.rows[0];
    const match = await bcrypt.compare(password, user.password_hash);

    if (!match) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    const token = jwt.sign(
      { id: user.id, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: '1d' }
    );

  res.json({
  message: 'Login successful',
  token,
  role: user.role
});

  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ================== FORGOT PASSWORD ==================
app.post('/forgot-password', async (req, res) => {
  const { username } = req.body;

  if (!username) {
    return res.status(400).json({ message: 'Username required' });
  }

  try {
    const resetToken = jwt.sign(
      { username },
      process.env.JWT_SECRET,
      { expiresIn: '15m' }
    );

    await pool.query(
      `
      UPDATE users
      SET reset_token = $1,
          reset_token_expiry = NOW() + INTERVAL '15 minutes'
      WHERE username = $2
      `,
      [resetToken, username]
    );

    res.json({
      message: 'Password reset token generated',
      reset_token: resetToken
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Error generating reset token' });
  }
});

// ================== RESET PASSWORD ==================
app.post('/reset-password', async (req, res) => {
  const { token, newPassword } = req.body;

  if (!token || !newPassword) {
    return res.status(400).json({ message: 'Token and new password required' });
  }

  try {
    jwt.verify(token, process.env.JWT_SECRET);

    const result = await pool.query(
      `
      SELECT * FROM users
      WHERE reset_token = $1
        AND reset_token_expiry > NOW()
      `,
      [token]
    );

    if (result.rows.length === 0) {
      return res.status(400).json({ message: 'Invalid or expired token' });
    }

    const hashedPassword = await bcrypt.hash(newPassword, 10);

    await pool.query(
      `
      UPDATE users
      SET password_hash = $1,
          reset_token = NULL,
          reset_token_expiry = NULL
      WHERE reset_token = $2
      `,
      [hashedPassword, token]
    );

    res.json({ message: 'Password reset successful' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Password reset failed' });
  }
});

// ================== ADMIN DASHBOARD ==================
app.get(
  '/admin/dashboard',
  authMiddleware,
  roleMiddleware('ADMIN'),
  (req, res) => {
    res.json({
      message: 'Welcome Admin 👑',
      user: req.user
    });
  }
);

// ================== PRODUCTS ==================

// ADD PRODUCT (ADMIN)
app.post(
  '/products',
  authMiddleware,
  roleMiddleware('ADMIN'),
  async (req, res) => {
    const { name, price } = req.body;

    if (!name || !price) {
      return res.status(400).json({ message: 'Name and price required' });
    }

    await pool.query(
      'INSERT INTO products (name, price, created_by) VALUES ($1, $2, $3)',
      [name, price, req.user.id]
    );

    res.json({ message: 'Product added successfully' });
  }
);

// GET PRODUCTS (ADMIN + USER)
app.get(
  '/products',
  authMiddleware,
  roleMiddleware('ADMIN', 'USER'),
  async (req, res) => {
    const result = await pool.query('SELECT * FROM products ORDER BY id DESC');
    res.json(result.rows);
  }
);

// UPDATE PRODUCT (ADMIN)
app.put(
  '/products/:id',
  authMiddleware,
  roleMiddleware('ADMIN'),
  async (req, res) => {
    const { name, price } = req.body;
    const { id } = req.params;

    await pool.query(
      'UPDATE products SET name=$1, price=$2 WHERE id=$3',
      [name, price, id]
    );

    res.json({ message: 'Product updated successfully' });
  }
);

// DELETE PRODUCT (ADMIN)
app.delete(
  '/products/:id',
  authMiddleware,
  roleMiddleware('ADMIN'),
  async (req, res) => {
    await pool.query('DELETE FROM products WHERE id=$1', [req.params.id]);
    res.json({ message: 'Product deleted successfully' });
  }
);

// ================== ORDERS ==================

app.post(
  '/orders',
  authMiddleware,
  roleMiddleware('USER', 'ADMIN'),
  async (req, res) => {
    const { total_amount } = req.body;

    await pool.query(
      'INSERT INTO orders (user_id, total_amount) VALUES ($1, $2)',
      [req.user.id, total_amount]
    );

    res.json({ message: 'Order placed successfully' });
  }
);

app.get(
  '/orders/my',
  authMiddleware,
  roleMiddleware('USER', 'ADMIN'),
  async (req, res) => {
    const result = await pool.query(
      'SELECT * FROM orders WHERE user_id=$1',
      [req.user.id]
    );
    res.json(result.rows);
  }
);

app.get(
  '/orders',
  authMiddleware,
  roleMiddleware('ADMIN'),
  async (req, res) => {
    const result = await pool.query(
      `
      SELECT o.*, u.username
      FROM orders o
      JOIN users u ON o.user_id = u.id
      `
    );
    res.json(result.rows);
  }
);

// ================== REGISTER (TEMP, MATCHES LOGIN SCHEMA) ==================
app.post("/register", async (req, res) => {
  try {
    const { username, password, role } = req.body;

    if (!username || !password) {
      return res.status(400).json({ message: "Missing fields" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const userResult = await pool.query(
      `INSERT INTO users (username, password_hash)
       VALUES ($1, $2)
       RETURNING id`,
      [username, hashedPassword]
    );

    const userId = userResult.rows[0].id;

    const roleResult = await pool.query(
      `SELECT id FROM roles WHERE name = $1`,
      [role || "USER"]
    );

    const roleId = roleResult.rows[0].id;

    await pool.query(
      `INSERT INTO user_roles (user_id, role_id)
       VALUES ($1, $2)`,
      [userId, roleId]
    );

    res.json({ message: "User registered successfully" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Registration failed" });
  }
});

// ================== SERVER ==================
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`🚀 Server running on http://localhost:${PORT}`);
});
