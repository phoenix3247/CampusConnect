-- Admin signup and event approval visibility.
-- Keep this role available to users selecting Admin on the signup page.
drop policy if exists "users insert own account row" on public.users;
create policy "users insert own account row"
  on public.users for insert to authenticated
  with check (
    id = auth.uid()
    and role in ('Student', 'Organizer', 'Admin')
  );

grant update on table public.users to authenticated;
drop policy if exists "users update own account row" on public.users;
create policy "users update own account row"
  on public.users for update to authenticated
  using (id = auth.uid())
  with check (
    id = auth.uid()
    and role in ('Student', 'Organizer', 'Admin')
  );

grant select on table public.events to authenticated;

drop policy if exists "admins read all events" on public.events;
create policy "admins read all events"
  on public.events for select to authenticated
  using (
    exists (
      select 1
      from public.users
      where users.id = auth.uid()
        and users.role = 'Admin'
    )
  );
