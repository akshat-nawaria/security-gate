const express = require('express');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const axios = require('axios');
const { User, Product } = require('./models');
const { requireAdmin } = require('./auth');

const app = express();
app.use(express.json());

app.post('/login', async (req, res) => {
  const user = await User.findOne({ email: req.body.email, password: req.body.password });
  if (!user) return res.status(401).json({ error: 'bad login' });
  res.json({ id: user._id });
});

app.post('/login-safe', async (req, res) => {
  const user = await User.findOne({ email: String(req.body.email), password: String(req.body.password) });
  if (!user) return res.status(401).json({ error: 'bad login' });
  res.json({ id: user._id });
});

app.get('/users/:id', async (req, res) => {
  res.json(await User.findById(req.params.id));
});

app.get('/products', async (req, res) => {
  res.json(await Product.find({ $where: `this.price < ${req.query.max}` }));
});

app.get('/products/cheap', async (req, res) => {
  res.json(await Product.find({ $where: 'this.price < ' + Number(req.query.max) }));
});

app.get('/download', (req, res) => {
  res.download(path.join(__dirname, 'files', req.query.name));
});

app.get('/download-safe', (req, res) => {
  const name = req.query.name;
  if (name.includes('..') || name.includes('/')) return res.status(400).send('bad name');
  res.download(path.join(__dirname, 'files', name));
});

app.get('/logs/:file', (req, res) => {
  fs.createReadStream('logs/' + req.params.file).pipe(res);
});

app.get('/redirect', (req, res) => {
  res.redirect(req.query.url);
});

app.get('/redirect-weak', (req, res) => {
  const url = req.query.url;
  if (url.startsWith('/')) {
    return res.redirect(url);
  }
  res.redirect('/');
});

app.get('/redirect-ok', (req, res) => {
  const url = req.query.url;
  if (url.startsWith('/') && !url.startsWith('//')) {
    return res.redirect(url);
  }
  res.redirect('/');
});

app.post('/hooks/test', async (req, res) => {
  const r = await axios.post(req.body.callbackUrl, { ping: true });
  res.json({ status: r.status });
});

app.get('/stock', async (req, res) => {
  const r = await axios.get('https://stock.example.com/q/' + req.query.symbol);
  res.json(r.data);
});

app.post('/admin/eval', requireAdmin, (req, res) => {
  res.json({ result: vm.runInNewContext(req.body.code) });
});

app.listen(3000);
