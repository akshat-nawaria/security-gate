"""Feature 12 test apps. Answers are in EXPECTED.md, written before the first scan.  python verify-f12/make_apps.py"""

from __future__ import annotations

import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent

APPS: dict[str, dict[str, str]] = {
    # ---------------------------------------------------------------------------------------- A. Supabase + Next.js
    "next-supabase-rls": {
        "package.json": '''{
  "name": "supa-notes",
  "private": true,
  "dependencies": { "@supabase/supabase-js": "2.49.1", "next": "15.5.7", "react": "19.2.1", "react-dom": "19.2.1" }
}
''',
        "src/lib/supabase.ts": '''import { createClient } from "@supabase/supabase-js";

export const supabase = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!
);
''',
        "src/app/page.tsx": '''"use client";
import { supabase } from "@/lib/supabase";

export default async function Page() {
  const { data } = await supabase.from("posts").select("*");
  return <pre>{JSON.stringify(data)}</pre>;
}
''',
        "supabase/config.toml": 'project_id = "supa-notes"\n',
        "supabase/migrations/20250101000000_init.sql": '''-- profiles: people's data, RLS never enabled  (A1)
create table public.profiles (
  id uuid primary key references auth.users,
  email text not null,
  full_name text,
  phone text
);

-- posts: public content, RLS on, read for everyone (quiet: catalogue)
create table public.posts (
  id bigint generated always as identity primary key,
  title text not null,
  body text
);
alter table public.posts enable row level security;
create policy "anyone can read posts" on public.posts for select using (true);

-- messages: RLS on, but one policy opens everything to everyone  (A2)
create table messages (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users not null,
  content text
);
alter table messages enable row level security;
create policy "Enable all access" on messages for all using (true) with check (true);

-- orders: any signed-in user reads everyone's orders  (A3)
create table public.orders (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users not null,
  total integer not null
);
alter table public.orders enable row level security;
create policy "logged in users read orders" on public.orders for select to authenticated using (true);
create policy "own orders insert" on public.orders for insert to authenticated with check (auth.uid() = user_id);

-- waitlist: anyone may add an email (needs triage, medium)  (A4)
create table public.waitlist (
  id bigint generated always as identity primary key,
  email text not null
);
alter table public.waitlist enable row level security;
create policy "anyone can join" on public.waitlist for insert to anon with check (true);

-- tasks: owner policies only (quiet)
create table public.tasks (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users not null default auth.uid(),
  title text
);
alter table public.tasks enable row level security;
create policy "own tasks" on public.tasks for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- audit log lives in a private schema: not served by the Data API (quiet)
create schema if not exists private;
create table private.audit_log (id bigint primary key, actor_email text, action text);

-- a function body mentioning tables must not confuse the reader (quiet)
create or replace function public.touch() returns trigger language plpgsql as $$
begin
  -- create table fake_table (x int);
  new.updated_at = now();
  return new;
end;
$$;
''',
        "supabase/migrations/20250201000000_invoices.sql": '''/* invoices created without RLS here ... */
create table if not exists "public"."invoices" (
  id bigint primary key,
  customer_id uuid not null,
  amount integer
);
''',
        "supabase/migrations/20250301000000_secure_invoices.sql": '''-- ... and secured in a later migration (quiet)
alter table "public"."invoices" enable row level security;
create policy "own invoices" on public.invoices for select using (auth.uid() = customer_id);

-- settings: RLS switched OFF again later  (A5, high: no people's data)
create table public.app_settings (key text primary key, value text);
alter table public.app_settings enable row level security;
alter table public.app_settings disable row level security;

-- a table created and dropped (quiet)
create table public.tmp_import (id int, email text);
drop table public.tmp_import;
''',
    },
    # ---------------------------------------------------------------------------------------- B. Firebase
    "firebase-shop": {
        "package.json": '''{ "name": "fire-shop", "private": true, "dependencies": { "firebase": "11.3.1", "react": "19.2.1" } }
''',
        "firebase.json": '''{ "firestore": { "rules": "firestore.rules" }, "storage": { "rules": "storage.rules" },
  "database": { "rules": "database.rules.json" } }
''',
        "firestore.rules": '''rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    // catalogue: anyone can read (B1: high, needs triage: public-looking path)
    match /products/{productId} {
      allow read: if true;
      allow write: if request.auth != null && request.auth.token.admin == true;
    }
    // users: owner only (quiet)
    match /users/{userId} {
      allow read, write: if request.auth != null && request.auth.uid == userId;
    }
    // orders: test-mode rule left in (B2: critical)
    match /orders/{orderId} {
      allow read, write: if request.time < timestamp.date(2026, 1, 15);
    }
    // reviews: anyone can write (B3: critical)
    match /reviews/{reviewId} {
      allow create, update: if true;
    }
  }
}
''',
        "storage.rules": '''rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /avatars/{userId}/{file} {
      allow read: if true;
      allow write: if request.auth != null && request.auth.uid == userId;
    }
  }
}
''',
        "database.rules.json": '''{
  "rules": {
    "chat": {
      ".read": true,
      ".write": "auth != null"
    }
  }
}
''',
    },
    "firebase-safe": {
        "package.json": '''{ "name": "fire-safe", "private": true, "dependencies": { "firebase": "11.3.1" } }
''',
        "firestore.rules": '''rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if false;
    }
    match /notes/{noteId} {
      allow read, update, delete: if request.auth != null && request.auth.uid == resource.data.ownerId;
      allow create: if request.auth != null && request.auth.uid == request.resource.data.ownerId;
    }
  }
}
''',
    },
    # ---------------------------------------------------------------------------------------- C. plain Postgres
    "express-postgres": {
        "package.json": '''{ "name": "pg-api", "private": true, "dependencies": { "express": "4.21.2", "pg": "8.13.1" } }
''',
        "db/schema.sql": '''create table users (id serial primary key, email text not null, password_hash text not null);
create table orders (id serial primary key, user_id int references users(id), total int);
''',
    },
}


if __name__ == "__main__":
    for name, files in APPS.items():
        base = ROOT / name
        if base.exists():
            shutil.rmtree(base)
        for rel, text in files.items():
            p = base / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
    print("wrote", ", ".join(APPS))
