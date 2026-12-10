const express = require('express');
const db = require('../db');

const app = express();
app.get('/seed', async (req, res) => {
  await db.query("INSERT INTO products (name) VALUES ('" + req.query.name + "')");
  res.send('ok');
});
app.listen(3001);
