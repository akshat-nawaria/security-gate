const express = require('express');
const { Admin } = require('../models');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

router.post('/admins', requireAuth, async (req, res) => {
  const { email, password } = req.body;
  await Admin.create({ email, password });
  res.status(201).end();
});

module.exports = router;
