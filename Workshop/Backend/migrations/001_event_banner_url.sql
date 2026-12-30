alter table public.events add column if not exists banner_url text;
alter table public.user_data alter column password drop not null;
update storage.buckets set public = true where id = 'event-banners';

-- The bucket is public so public event cards can render uploaded banners.
-- Only the organizer who owns an object path can upload or remove that object.
drop policy if exists "organizers upload their event banners" on storage.objects;
create policy "organizers upload their event banners"
  on storage.objects for insert to authenticated
  with check (
    bucket_id = 'event-banners'
    and (storage.foldername(name))[1] = auth.uid()::text
  );

drop policy if exists "organizers remove their event banners" on storage.objects;
create policy "organizers remove their event banners"
  on storage.objects for delete to authenticated
  using (
    bucket_id = 'event-banners'
    and (storage.foldername(name))[1] = auth.uid()::text
  );

-- Event rows are tied to the signed-in organizer id.
drop policy if exists "organizers create own events" on public.events;
create policy "organizers create own events"
  on public.events for insert to authenticated
  with check (organizer_id = auth.uid());

-- Signup stores only profile fields here; Supabase Auth owns the password.
drop policy if exists "users insert own account row" on public.users;
create policy "users insert own account row"
  on public.users for insert to authenticated
  with check (id = auth.uid());
drop policy if exists "users update own account row" on public.users;
create policy "users update own account row"
  on public.users for update to authenticated
  using (id = auth.uid()) with check (id = auth.uid());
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
