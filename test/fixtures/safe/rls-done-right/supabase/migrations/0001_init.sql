create table public.todos (id bigint primary key, user_id uuid, title text);
alter table public.todos enable row level security;
create policy "own rows" on public.todos
  for all to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);

create table public.categories (id int primary key, name text);
alter table public.categories enable row level security;
create policy "public read" on public.categories for select using (true);
