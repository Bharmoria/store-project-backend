const pool = require('../db');

// GET /admin/users
exports.getAllUsers = async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        u.id,
        u.username,
        r.name AS role
      FROM users u
      JOIN user_roles ur ON u.id = ur.user_id
      JOIN roles r ON r.id = ur.role_id
      ORDER BY u.id
    `);

    res.status(200).json(result.rows);
  } catch (err) {
    console.error('Admin get users error:', err);
    res.status(500).json({ message: 'Server error' });
  }
};

// GET /admin/roles
exports.getAllRoles = async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT id, name
      FROM roles
      ORDER BY id
    `);

    res.status(200).json(result.rows);
  } catch (err) {
    console.error('Admin get roles error:', err);
    res.status(500).json({ message: 'Server error' });
  }
};
