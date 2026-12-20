create table public.audit (id bigint primary key);
alter table public.audit enable row level security;
create policy "service only" on public.audit for all to service_role using (true) with check (true);
