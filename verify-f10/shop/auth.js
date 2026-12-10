const jwt = require('jsonwebtoken');

function requireLogin(req, res, next) {
  try {
    req.user = jwt.verify(req.headers.authorization || '', process.env.JWT_SECRET, { algorithms: ['HS256'] });
    next();
  } catch (e) {
    res.status(401).json({ error: 'login required' });
  }
}

function requireAdmin(req, res, next) {
  requireLogin(req, res, () => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'admins only' });
    next();
  });
}

module.exports = { requireLogin, requireAdmin };
