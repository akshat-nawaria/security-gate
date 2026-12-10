const express = require('express');
const router = express.Router();

router.get('/sso/callback', async (req, res) => {
  const profile = await exchangeCode(String(req.query.code));
  req.session.user = profile;
  res.redirect('/dashboard');
});

module.exports = router;
