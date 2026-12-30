-- Supabase Auth owns passwords. Keep the legacy profile column, but do not
-- require or store a duplicate plaintext password in public.user_data.
alter table public.user_data alter column password drop not null;

grant usage on schema public to authenticated;
grant select, insert, update on table public.user_data to authenticated;
alter table public.user_data enable row level security;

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
