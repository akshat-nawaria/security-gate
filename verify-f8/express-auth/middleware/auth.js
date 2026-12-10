const jwt = require('jsonwebtoken');
const { JWT_SECRET } = require('../config/jwt');

function requireAuth(req, res, next) {
  try {
    req.user = jwt.verify(req.headers.authorization || '', JWT_SECRET);
    next();
  } catch (e) {
    res.status(401).end();
  }
}

module.exports = { requireAuth };
