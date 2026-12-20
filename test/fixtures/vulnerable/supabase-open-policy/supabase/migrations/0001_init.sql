create table public.orders (id bigint primary key, user_id uuid);
alter table public.orders enable row level security;
create policy "anyone" on public.orders
  for all using (true) with check (true);
