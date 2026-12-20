-- create table public.old_notes (id int);
/* alter table public.notes disable row level security; */
create table public.notes (id bigint primary key, user_id uuid);
alter table public.notes enable row level security;
create policy "own notes" on public.notes
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);
