"""Writes the fresh app used to verify Feature 10 (CVSS + policy file; see EXPECTED.md). Run: python make_apps.py"""
import json
import textwrap
from pathlib import Path

HERE = Path(__file__).parent

POLICY = """
version: 1
fail_on: high
rules:
  config.security_headers: { disabled: true }
  injection.redirect: { severity: high }
ignore_paths: ["scripts/**"]
accept:
  - rule: config.dockerfile
    path: Dockerfile
    reason: "Runs in a gVisor sandbox, tracked in SEC-142"
    expires: 2099-12-31
  - rule: config.cors
    reason: "Partner widget needs it until the January release"
    expires: 2026-12-01
"""

SHOP = {
    "package.json": json.dumps({"name": "shop", "private": True, "dependencies": {
        "express": "4.21.2", "cors": "2.8.5", "jsonwebtoken": "9.0.2", "pg": "8.13.1"}}, indent=2),
    "db.js": "const { Pool } = require('pg');\nmodule.exports = new Pool();\n",
    "auth.js": """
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
""",
    "server.js": """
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
""",
    "scripts/seed.js": """
const express = require('express');
const db = require('../db');

const app = express();
app.get('/seed', async (req, res) => {
  await db.query("INSERT INTO products (name) VALUES ('" + req.query.name + "')");
  res.send('ok');
});
app.listen(3001);
""",
    "public/index.html": "<h1>Shop</h1>\n",
    "Dockerfile": """
FROM node:22-alpine
WORKDIR /app
COPY . .
RUN npm ci --omit=dev
CMD ["node", "server.js"]
""",
    ".security-gate.yml": POLICY,
}


def write(name: str, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = HERE / name / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(content).lstrip("\n"), encoding="utf-8")


if __name__ == "__main__":
    write("shop", SHOP)
    typo = dict(SHOP)
    typo[".security-gate.yml"] = POLICY.replace("ignore_paths:", "ignore_path:")
    write("shop-typo", typo)
    print("wrote shop, shop-typo in", HERE)
