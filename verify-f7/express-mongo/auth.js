const jwt = require('jsonwebtoken');

function requireAdmin(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
  } catch (e) {
    return res.status(401).json({ error: 'login required' });
  }
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'admins only' });
  next();
}

module.exports = { requireAdmin };
