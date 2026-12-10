const express = require('express');
const { User } = require('../models');
const { hashPassword } = require('../lib/hash');
const { issue } = require('../config/jwt');

const router = express.Router();

router.post('/signup', async (req, res) => {
  const { email, password } = req.body;
  const user = await User.create({ email: String(email), passwordHash: hashPassword(password) });
  res.status(201).json({ id: user._id });
});

router.post('/login', async (req, res) => {
  console.log("login attempt", req.body);
  const { email, password } = req.body;
  const user = await User.findOne({ email: String(email) });
  if (!user || user.passwordHash !== hashPassword(password)) return res.status(401).end();
  req.session.regenerate(() => {
    req.session.userId = user._id;
    res.cookie("token", issue(user), { httpOnly: true });
    res.json({ ok: true });
  });
});

module.exports = router;
