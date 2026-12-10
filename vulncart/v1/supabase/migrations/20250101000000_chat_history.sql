create table public.chat_messages (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users not null,
  role text not null,
  content text not null,
  created_at timestamptz default now()
);
