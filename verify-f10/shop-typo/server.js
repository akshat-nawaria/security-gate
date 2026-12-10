const express = require('express');
const cors = require('cors');
const db = require('./db');
const { requireLogin, requireAdmin } = require('./auth');

const app = express();
app.use(cors({ origin: true, credentials: true }));

app.get('/products/search', async (req, res) => {
  const { rows } = await db.query(`SELECT * FROM products WHERE name LIKE '%${req.query.q}%'`);
  res.json(rows);
});

app.get('/admin/report', requireAdmin, async (req, res) => {
  const { rows } = await db.query('SELECT * FROM orders WHERE status = ' + req.query.status);
  res.json(rows);
});

app.get('/go', requireLogin, (req, res) => {
  res.redirect(req.query.next);
});

app.get('/', (req, res) => res.sendFile(__dirname + '/public/index.html'));

app.listen(3000);
