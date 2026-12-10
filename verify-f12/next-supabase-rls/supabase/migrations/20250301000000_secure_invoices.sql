-- ... and secured in a later migration (quiet)
alter table "public"."invoices" enable row level security;
create policy "own invoices" on public.invoices for select using (auth.uid() = customer_id);

-- settings: RLS switched OFF again later  (A5, high: no people's data)
create table public.app_settings (key text primary key, value text);
alter table public.app_settings enable row level security;
alter table public.app_settings disable row level security;

-- a table created and dropped (quiet)
create table public.tmp_import (id int, email text);
drop table public.tmp_import;
