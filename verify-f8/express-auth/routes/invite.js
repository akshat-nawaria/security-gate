const crypto = require('crypto');
const express = require('express');
const router = express.Router();

router.post('/invite', async (req, res) => {
  const inviteCode = crypto.randomBytes(16).toString('hex');
  res.json({ inviteCode });
});

module.exports = router;
