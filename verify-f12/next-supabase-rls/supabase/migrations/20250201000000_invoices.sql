/* invoices created without RLS here ... */
create table if not exists "public"."invoices" (
  id bigint primary key,
  customer_id uuid not null,
  amount integer
);
