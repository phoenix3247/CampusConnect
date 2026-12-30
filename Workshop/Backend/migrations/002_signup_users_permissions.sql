-- Allow an authenticated user to create and read their own account/profile rows.
-- PostgreSQL table grants and Supabase RLS policies are both required.
grant usage on schema public to authenticated;
grant select, insert on table public.users to authenticated;
grant select, insert, update on table public.user_data to authenticated;
alter table public.users enable row level security;
alter table public.user_data enable row level security;

drop policy if exists "users insert own account row" on public.users;
create policy "users insert own account row"
  on public.users for insert to authenticated
  with check (
    id = auth.uid()
    and role in ('Student', 'Organizer')
  );

drop policy if exists "users update own account row" on public.users;
drop policy if exists "users read own account row" on public.users;
create policy "users read own account row"
  on public.users for select to authenticated
  using (id = auth.uid());

drop policy if exists "user data insert own profile" on public.user_data;
create policy "user data insert own profile"
  on public.user_data for insert to authenticated
  with check (id = auth.uid());
drop policy if exists "user data update own profile" on public.user_data;
create policy "user data update own profile"
  on public.user_data for update to authenticated
  using (id = auth.uid()) with check (id = auth.uid());
drop policy if exists "user data read own profile" on public.user_data;
create policy "user data read own profile"
  on public.user_data for select to authenticated
  using (id = auth.uid());
