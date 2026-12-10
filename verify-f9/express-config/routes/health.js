const express = require('express');
const router = express.Router();

router.get('/health', (req, res) => {
  res.json({ ok: true, node: process.version });
});

router.get('/ready', async (req, res) => {
  try {
    await checkDb();
    res.json({ ready: true });
  } catch (err) {
    console.error(err.stack);
    res.status(503).json({ ready: false, error: 'database unavailable' });
  }
});

module.exports = router;
