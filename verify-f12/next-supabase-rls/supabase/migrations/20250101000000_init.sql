-- profiles: people's data, RLS never enabled  (A1)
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
