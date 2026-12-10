const express = require('express');
const session = require('express-session');
const rateLimit = require('express-rate-limit');

const app = express();
app.use(express.json());
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { secure: true, httpOnly: true, sameSite: "lax" },
}));
app.use('/login', rateLimit({ windowMs: 60_000, max: 5, keyGenerator: (req) => req.ip }));
app.use(require('./routes/auth'));
app.use(require('./routes/admin'));
app.use(require('./routes/sso'));
app.use(require('./routes/reset'));
app.use(require('./routes/invite'));
app.listen(3000);
