"""Writes the three fresh apps used to verify Feature 9 (configuration; see EXPECTED.md). Run: python make_apps.py"""
import json
import textwrap
from pathlib import Path

HERE = Path(__file__).parent

A = {
    "package.json": json.dumps({"name": "express-config", "private": True, "dependencies": {
        "express": "4.21.2", "cors": "2.8.5", "errorhandler": "1.5.1", "serve-index": "1.9.1", "ejs": "3.1.10"}},
        indent=2),
    "server.js": """
const express = require('express');
const cors = require('cors');
const errorhandler = require('errorhandler');
const serveIndex = require('serve-index');

const app = express();
app.set('view engine', 'ejs');
app.use(cors({ origin: true, credentials: true }));
app.use(express.static(__dirname));
app.use('/backups', serveIndex('backups'));
app.use(require('./routes/health'));

app.get('/', (req, res) => res.render('home'));

app.use((err, req, res, next) => {
  res.status(500).json({ message: err.message, stack: err.stack });
});
app.use(errorhandler());

app.listen(3000);
""",
    "routes/health.js": """
const express = require('express');
const router = express.Router();

router.get('/health', (req, res) => {
  res.json({ ok: true, node: process.version });
});

router.get('/ready', async (req, res) => {
  try {
    await checkDb();
    res.json({ ready: true });
  } catch (err) {
    console.error(err.stack);
    res.status(503).json({ ready: false, error: 'database unavailable' });
  }
});

module.exports = router;
""",
    "views/home.ejs": "<h1>Home</h1>\n",
    "public/app.js": "console.log('app');\n//# sourceMappingURL=app.js.map\n",
    "public/app.js.map": "{\"version\":3,\"sources\":[\"src/app.ts\"],\"mappings\":\"\"}\n",
    "public/db-backup.sql": "-- backup\nCREATE TABLE users (id int);\n",
    "Dockerfile": """
FROM node:latest
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
COPY .env .env
ENV NODE_ENV=production
ENV JWT_SECRET=k8Rz2vQp9LmX4sTn7WcY
EXPOSE 3000
CMD ["node", "server.js"]
""",
}

B = {
    "package.json": json.dumps({"name": "next-config", "private": True,
                                "dependencies": {"next": "15.3.2", "react": "19.0.0"}}, indent=2),
    "tsconfig.json": json.dumps({"compilerOptions": {"paths": {"@/*": ["./*"]}}}, indent=2),
    "next.config.mjs": """
/** @type {import('next').NextConfig} */
const nextConfig = {
  productionBrowserSourceMaps: true,
  async rewrites() {
    return [
      { source: "/.env", destination: "/api/env-dump" },
      { source: "/docs/:slug", destination: "/help/:slug" },
    ];
  },
};

export default nextConfig;
""",
    "app/api/debug/route.ts": """
export async function GET() {
  return Response.json({ versions: process.versions, env: process.env });
}
""",
    "app/api/ok/route.ts": """
export async function GET() {
  try {
    return Response.json({ ok: await ping() });
  } catch (e) {
    console.error((e as Error).stack);
    return Response.json({ error: "failed" }, { status: 500 });
  }
}

async function ping() {
  return true;
}
""",
    "app/page.tsx": "export default function Home() {\n  return <h1>Shop</h1>;\n}\n",
    "Dockerfile": """
FROM node:22-alpine AS builder
WORKDIR /app
COPY . .
RUN npm ci && npm run build

FROM node:22-alpine
WORKDIR /app
RUN addgroup -S nextjs && adduser -S nextjs -G nextjs
COPY --from=builder --chown=nextjs:nextjs /app/.next/standalone ./
USER nextjs
CMD ["node", "server.js"]
""",
}

C = {
    "requirements.txt": "fastapi==0.115.0\nuvicorn==0.32.0\n",
    "app/__init__.py": "",
    "app/main.py": """
import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.routes import router

app = FastAPI(debug=True)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"])
app.include_router(router)
app.mount("/", StaticFiles(directory="."), name="root")

if __name__ == "__main__":
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
""",
    "app/routes.py": """
import traceback

from fastapi import APIRouter

router = APIRouter()


@router.get("/report")
def report():
    try:
        return {"total": compute()}
    except Exception:
        return {"detail": traceback.format_exc()}


def compute() -> int:
    return 1
""",
    "Dockerfile": """
FROM python:3.12-slim
ARG PIP_INDEX_TOKEN=pypi-AgEIcHlwaS5vcmcCJGM2
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY app app
RUN useradd --create-home app
USER app
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0"]
""",
}


def write(name: str, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = HERE / name / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(content).lstrip("\n"), encoding="utf-8")


if __name__ == "__main__":
    write("express-config", A)
    write("next-config", B)
    write("fastapi-config", C)
    print("wrote express-config, next-config, fastapi-config in", HERE)
