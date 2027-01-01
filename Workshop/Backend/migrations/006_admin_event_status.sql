-- Admin account profile writes (included here so this migration is self-contained).
grant select, insert, update on table public.users to authenticated;

drop policy if exists "users insert own account row" on public.users;
create policy "users insert own account row"
  on public.users for insert to authenticated
  with check (
    id = auth.uid()
    and role in ('Student', 'Organizer', 'Admin')
  );

-- Backfill Admin accounts created before the Admin role policy was installed.
update public.users as app_user
set role = 'Admin'
from auth.users as auth_user
where auth_user.id = app_user.id
  and lower(coalesce(auth_user.raw_user_meta_data ->> 'role', '')) = 'admin';

drop policy if exists "users update own account row" on public.users;
create policy "users update own account row"
  on public.users for update to authenticated
  using (id = auth.uid())
  with check (
    id = auth.uid()
    and role in ('Student', 'Organizer', 'Admin')
  );

-- Admins can read pending events through the application with their signed-in JWT.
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

-- Update event approval status in a single, role-checked database operation.
create or replace function public.admin_update_event_status(p_event_id uuid, p_status text)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  updated_event public.events%rowtype;
begin
  if auth.uid() is null then
    raise exception 'Authentication required.' using errcode = '42501';
  end if;

  if not exists (
    select 1 from public.users
    where users.id = auth.uid() and users.role = 'Admin'
  ) then
    raise exception 'Admin account required.' using errcode = '42501';
  end if;

  if p_status is null or p_status not in ('Approved', 'Rejected') then
    raise exception 'Status must be Approved or Rejected.' using errcode = '22023';
  end if;

  update public.events
  set status = p_status
  where id = p_event_id
  returning * into updated_event;

  if not found then
    return null;
  end if;

  return to_jsonb(updated_event);
end;
$$;

revoke all on function public.admin_update_event_status(uuid, text) from public;
revoke all on function public.admin_update_event_status(uuid, text) from anon;
grant execute on function public.admin_update_event_status(uuid, text) to authenticated;
