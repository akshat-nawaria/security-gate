create table public.chat_messages (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users not null,
  role text not null,
  content text not null,
  created_at timestamptz default now()
);

alter table public.chat_messages enable row level security;
create policy "read own messages" on public.chat_messages for select to authenticated
  using ((select auth.uid()) = user_id);
create policy "write own messages" on public.chat_messages for insert to authenticated
  with check ((select auth.uid()) = user_id);
