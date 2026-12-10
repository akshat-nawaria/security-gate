const crypto = require('crypto');

function hashPassword(pw) {
  return crypto.createHash('sha1').update(pw).digest('hex');
}

module.exports = { hashPassword };
