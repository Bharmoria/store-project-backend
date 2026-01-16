const express = require('express');
const router = express.Router();

const verifyToken = require('../middleware/auth');
const requireRole = require('../middleware/role');
const adminController = require('../controllers/admin.controller');

router.get(
  '/users',
  verifyToken,
  requireRole('ADMIN'),
  adminController.getAllUsers
);

router.get(
  '/roles',
  verifyToken,
  requireRole('ADMIN'),
  adminController.getAllRoles
);

module.exports = router;
