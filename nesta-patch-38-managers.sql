-- NESTA PATCH 38 - Managers: an agent or caretaker can help run the rent for an owner
-- Run AFTER patch 37. Run BEFORE uploading the new index.html. Safe to run more than once.
--
-- The owner invites a manager with a one-time code, for one property or for all of them, at one of three levels:
--   1 View only      see the payments, balances and who is overdue
--   2 Record rent    also mark rent as received, reject a payment that did not arrive, and print receipts
--   3 Full manager   also add tenants and waive a payment
-- Managers see the rent only. They cannot see the tenant's checklists, photos, deposit or case notes.
-- Only the owner can end a tenancy, change the rent, and add or remove managers. The owner can remove a manager at any time.
-- Every change a manager makes is stamped with their name.

alter table public.rent_items add column if not exists updated_by uuid references public.profiles(id) on delete set null;

create table if not exists public.property_managers (
  id bigint generated always as identity primary key,
  owner_id uuid not null references public.profiles(id) on delete cascade,
  manager_id uuid not null references public.profiles(id) on delete cascade,
  property_id bigint references public.properties(id) on delete cascade,
  level int not null check (level in (1,2,3)),
  created_at timestamptz not null default now(),
  check (owner_id <> manager_id)
);
create unique index if not exists property_managers_all on public.property_managers (owner_id, manager_id) where property_id is null;
create unique index if not exists property_managers_one on public.property_managers (owner_id, manager_id, property_id) where property_id is not null;
create index if not exists property_managers_manager on public.property_managers (manager_id);

create table if not exists public.manager_invites (
  code text primary key,
  owner_id uuid not null references public.profiles(id) on delete cascade,
  property_id bigint references public.properties(id) on delete cascade,
  level int not null check (level in (1,2,3)),
  expires_at timestamptz not null,
  used_by uuid references public.profiles(id) on delete set null,
  used_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists manager_invites_owner on public.manager_invites (owner_id);

-- ======================= who can do what =======================
-- 4 = the owner, 1 to 3 = a manager's level, 0 = nothing
create or replace function public.tenancy_level(p_tid bigint) returns int
language sql stable security definer set search_path = public as $$
  select case when t.landlord_id = (select auth.uid()) then 4
              else coalesce((select max(m.level) from public.property_managers m
                              where m.owner_id = t.landlord_id and m.manager_id = (select auth.uid())
                                and (m.property_id is null or m.property_id = t.property_id)), 0) end
    from public.tenancies t where t.id = p_tid
$$;
create or replace function public.tenancy_access(p_tid bigint, p_need int) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce(public.tenancy_level(p_tid) >= p_need, false)
$$;
create or replace function public.property_can(p_property bigint, p_need int) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.properties p where p.id = p_property and (
      p.owner_id = (select auth.uid())
      or exists (select 1 from public.property_managers m where m.owner_id = p.owner_id and m.manager_id = (select auth.uid())
                  and m.level >= p_need and (m.property_id is null or m.property_id = p.id))))
$$;
create or replace function public.tenancy_ids_for_me() returns setof bigint
language sql stable security definer set search_path = public as $$
  select t.id from public.tenancies t
   where t.landlord_id = (select auth.uid()) or t.tenant_id = (select auth.uid()) or public.tenancy_level(t.id) >= 1
$$;

-- managers can read the tenancy basics, the rent and the properties they have been given, and nothing else
drop policy if exists "tenancy parties read" on public.tenancies;
create policy "tenancy parties read" on public.tenancies for select to authenticated
  using ((select auth.uid()) in (landlord_id, tenant_id) or public.tenancy_access(id, 1) or public.is_admin());
drop policy if exists "rent items parties read" on public.rent_items;
create policy "rent items parties read" on public.rent_items for select to authenticated
  using (public.is_tenancy_party(tenancy_id) or public.tenancy_access(tenancy_id, 1) or public.is_admin());
drop policy if exists "owners read properties" on public.properties;
create policy "owners read properties" on public.properties for select to authenticated
  using (owner_id = (select auth.uid()) or public.property_can(id, 1));
alter table public.property_managers enable row level security;
alter table public.manager_invites enable row level security;
revoke all on public.property_managers, public.manager_invites from anon, authenticated;
grant select on public.property_managers, public.manager_invites to authenticated;
drop policy if exists "manager parties read" on public.property_managers;
create policy "manager parties read" on public.property_managers for select to authenticated
  using (owner_id = (select auth.uid()) or manager_id = (select auth.uid()));
drop policy if exists "owner reads own invites" on public.manager_invites;
create policy "owner reads own invites" on public.manager_invites for select to authenticated using (owner_id = (select auth.uid()));

-- ======================= rent actions now allow managers at the right level =======================
create or replace function public.rent_record(iid bigint, p_amount numeric, p_method text, p_ref text, p_note text, p_date date default null) returns void
language plpgsql security definer set search_path = public as $$
declare i public.rent_items; newpaid numeric;
begin
  select ri.* into i from public.rent_items ri join public.tenancies t on t.id = ri.tenancy_id
   where ri.id = iid and public.tenancy_access(t.id, 2) and t.status = 'active' for update of ri;
  if not found then raise exception 'Payment not found'; end if;
  if i.status in ('paid','waived','in_escrow') then raise exception 'This payment is already closed'; end if;
  if p_amount is null or p_amount <= 0 then raise exception 'Enter the amount received'; end if;
  if p_method not in ('bank_transfer','cash','pos','cheque','other') then raise exception 'Choose how it was paid'; end if;
  if p_date is not null and (p_date > current_date or p_date < current_date - 365) then raise exception 'Check the payment date'; end if;
  newpaid := i.paid_amount + p_amount;
  if newpaid > i.amount then raise exception 'That is more than is owed on this payment'; end if;
  update public.rent_items
     set paid_amount = newpaid, status = case when newpaid >= i.amount then 'paid' else 'partial' end,
         method = p_method, reference = coalesce(left(p_ref, 80), reference), landlord_note = left(p_note, 300),
         paid_at = coalesce(p_date::timestamptz, now()), recorded_by = auth.uid(), updated_by = auth.uid(), updated_at = now()
   where id = iid;
end $$;

create or replace function public.rent_reject(iid bigint, p_note text) returns void
language plpgsql security definer set search_path = public as $$
begin
  update public.rent_items ri set status = 'scheduled', landlord_note = left(p_note, 300), updated_by = auth.uid(), updated_at = now()
    from public.tenancies t
   where ri.id = iid and ri.status = 'claimed' and t.id = ri.tenancy_id and public.tenancy_access(t.id, 2);
  if not found then raise exception 'Nothing to reject'; end if;
end $$;

create or replace function public.rent_waive(iid bigint, p_note text) returns void
language plpgsql security definer set search_path = public as $$
begin
  update public.rent_items ri set status = 'waived', landlord_note = left(p_note, 300), recorded_by = auth.uid(), updated_by = auth.uid(), updated_at = now()
    from public.tenancies t
   where ri.id = iid and ri.status in ('scheduled','partial','claimed') and t.id = ri.tenancy_id
     and public.tenancy_access(t.id, 3) and t.status = 'active';
  if not found then raise exception 'Nothing to waive'; end if;
end $$;

-- ======================= inviting a manager =======================
create or replace function public.manager_invite_create(p_property bigint, p_level int) returns text
language plpgsql security definer set search_path = public as $$
declare c text := substr(replace(gen_random_uuid()::text, '-', ''), 1, 12);
begin
  if not exists (select 1 from public.profiles where id = auth.uid() and role in ('landlord','agent')) then raise exception 'Only owners and agents can invite a manager'; end if;
  if p_level is null or p_level not in (1,2,3) then raise exception 'Choose what the manager can do'; end if;
  if p_property is not null and not exists (select 1 from public.properties where id = p_property and owner_id = auth.uid()) then raise exception 'Property not found'; end if;
  if (select count(*) from public.manager_invites where owner_id = auth.uid() and used_by is null and expires_at > now()) >= 10 then
    raise exception 'You have 10 invites waiting. Cancel one first'; end if;
  if (select count(*) from public.property_managers where owner_id = auth.uid()) >= 20 then raise exception 'You can have up to 20 manager roles'; end if;
  insert into public.manager_invites (code, owner_id, property_id, level, expires_at) values (c, auth.uid(), p_property, p_level, now() + interval '7 days');
  return c;
end $$;

create or replace function public.manager_invite_peek(p_code text)
returns table (owner_name text, property_name text, level int, expires_at timestamptz, usable boolean)
language sql stable security definer set search_path = public as $$
  select o.name, case when i.property_id is null then null else (select p.name from public.properties p where p.id = i.property_id) end,
         i.level, i.expires_at, (i.used_by is null and i.expires_at > now())
    from public.manager_invites i join public.profiles o on o.id = i.owner_id
   where auth.uid() is not null and i.code = lower(btrim(p_code))
$$;

create or replace function public.manager_invite_accept(p_code text) returns bigint
language plpgsql security definer set search_path = public as $$
declare i public.manager_invites; gid bigint;
begin
  if auth.uid() is null then raise exception 'Please sign in first'; end if;
  select * into i from public.manager_invites where code = lower(btrim(coalesce(p_code, ''))) for update;
  if not found or i.used_by is not null or i.expires_at < now() then raise exception 'That invite is not valid any more'; end if;
  if i.owner_id = auth.uid() then raise exception 'You cannot manage your own property'; end if;
  select id into gid from public.property_managers where owner_id = i.owner_id and manager_id = auth.uid() and property_id is not distinct from i.property_id;
  if found then
    update public.property_managers set level = greatest(level, i.level) where id = gid;
  else
    insert into public.property_managers (owner_id, manager_id, property_id, level) values (i.owner_id, auth.uid(), i.property_id, i.level) returning id into gid;
  end if;
  update public.manager_invites set used_by = auth.uid(), used_at = now() where code = i.code;
  return gid;
end $$;

create or replace function public.manager_invite_cancel(p_code text) returns void
language plpgsql security definer set search_path = public as $$
begin
  delete from public.manager_invites where code = lower(btrim(coalesce(p_code, ''))) and owner_id = auth.uid() and used_by is null;
  if not found then raise exception 'Nothing to cancel'; end if;
end $$;

-- the owner removes a manager, or a manager steps down
create or replace function public.manager_remove(p_id bigint) returns void
language plpgsql security definer set search_path = public as $$
begin
  delete from public.property_managers where id = p_id and (owner_id = auth.uid() or manager_id = auth.uid());
  if not found then raise exception 'Nothing to remove'; end if;
end $$;

-- ======================= access =======================
revoke execute on function public.tenancy_level(bigint) from public, anon;
revoke execute on function public.tenancy_access(bigint, int) from public, anon;
revoke execute on function public.rent_record(bigint, numeric, text, text, text, date) from public, anon;
revoke execute on function public.rent_reject(bigint, text) from public, anon;
revoke execute on function public.rent_waive(bigint, text) from public, anon;
revoke execute on function public.manager_invite_create(bigint, int) from public, anon;
revoke execute on function public.manager_invite_peek(text) from public, anon;
revoke execute on function public.manager_invite_accept(text) from public, anon;
revoke execute on function public.manager_invite_cancel(text) from public, anon;
revoke execute on function public.manager_remove(bigint) from public, anon;
grant execute on function public.tenancy_level(bigint) to authenticated;
grant execute on function public.tenancy_access(bigint, int) to authenticated;
grant execute on function public.rent_record(bigint, numeric, text, text, text, date) to authenticated;
grant execute on function public.rent_reject(bigint, text) to authenticated;
grant execute on function public.rent_waive(bigint, text) to authenticated;
grant execute on function public.manager_invite_create(bigint, int) to authenticated;
grant execute on function public.manager_invite_peek(text) to authenticated;
grant execute on function public.manager_invite_accept(text) to authenticated;
grant execute on function public.manager_invite_cancel(text) to authenticated;
grant execute on function public.manager_remove(bigint) to authenticated;
