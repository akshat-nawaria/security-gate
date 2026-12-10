"""Write a small "AI-built" demo app full of planted problems, plus a .zip of it, for trying the scanner.

    python scripts/make_demo_app.py ~/demo-app

The fake keys are generated at run time (never stored in this repository), so nothing here trips GitHub push
protection. Don't commit the generated folder: it is meant to look leaky.
"""

from __future__ import annotations

import base64
import json
import shutil
import sys
from pathlib import Path

from scanner.engine.secrets.model import B64URL, fake

MADE_UP_NPM = "vite-plugin-supabase-autoauth-pro"   # checked: 404 on npm (Dec 2026)
MADE_UP_PYPI = "fastapi-auth-shieldx"               # checked: 404 on PyPI (Dec 2026)


def _jwt(role: str) -> str:
    def b64(d: dict[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64({'iss': 'supabase', 'role': role, 'ref': 'demoprojectref'})}." \
           + fake("", 43, B64URL)


def build(root: Path) -> None:
    files = {
        "web/package.json": json.dumps({"name": "shop-web", "dependencies": {
            "react": "^18.2.0", "lodash": "4.17.15", MADE_UP_NPM: "^1.0.0"},
            "devDependencies": {"vite": "^5.0.0"}}, indent=2),
        "web/package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"react": "^18.2.0", "lodash": "4.17.15", MADE_UP_NPM: "^1.0.0"},
                 "devDependencies": {"vite": "^5.0.0"}},
            "node_modules/react": {"version": "18.2.0"},
            "node_modules/lodash": {"version": "4.17.15"},
            f"node_modules/{MADE_UP_NPM}": {"version": "1.0.0"},
            "node_modules/vite": {"version": "5.0.0", "dev": True}}}, indent=2),
        "web/src/lib/supabase.ts": "import { createClient } from '@supabase/supabase-js'\n"
                                   "export const supabase = createClient('https://demo.supabase.co', "
                                   f"'{_jwt('service_role')}')\n",
        "web/src/chat.ts": "const key = import.meta.env.VITE_OPENAI_API_KEY\n"
                           "export const ask = (q: string) => q + key\n",
        "web/.env": f"VITE_OPENAI_API_KEY={fake('sk-proj-', 80, B64URL)}\nVITE_SUPABASE_URL=https://demo.supabase.co\n",
        "api/config.py": f'STRIPE_SECRET_KEY = "{fake("sk_live_", 24)}"\n'
                         f'DATABASE_URL = "postgres://shop:{fake("", 18)}@db.shop-prod.example.net:5432/shop"\n',
        "api/requirements.txt": f"fastapi==0.110.0\njinja2==2.10\nreqeusts==2.31.0\n{MADE_UP_PYPI}==0.1.0\n",
        "api/.env.production": f"JWT_SECRET={fake('', 40)}\nDEBUG=false\n",
        "tests/fixtures/keys.py": f'TEST_STRIPE_KEY = "{fake("sk_test_", 24)}"  # decoy: must not block\n',
    }
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    root = Path(sys.argv[1]).expanduser().resolve()
    if root.exists() and any(root.iterdir()):
        print(f"{root} exists and is not empty; choose a new folder.")
        return 2
    build(root)
    archive = shutil.make_archive(str(root), "zip", root_dir=root)
    print(f"Demo app written to {root}\nZip written to {archive}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
