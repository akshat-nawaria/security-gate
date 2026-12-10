const express = require('express');
const router = express.Router();

router.post('/reset', async (req, res) => {
  const resetCode = Math.floor(100000 + Math.random() * 900000);
  await sendMail(String(req.body.email), `Your code: ${resetCode}`);
  res.json({ sent: true });
});

module.exports = router;
