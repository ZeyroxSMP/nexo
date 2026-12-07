-- NEXO database foundation for Supabase (Postgres + Auth + Realtime)
-- Run this entire file once in Supabase Dashboard -> SQL Editor.
create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text unique not null check (char_length(username) between 2 and 24),
  display_name text not null default 'NEXO user',
  avatar_url text,
  created_at timestamptz not null default now()
);

create table if not exists public.servers (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 48),
  owner_id uuid not null references auth.users(id) on delete cascade,
  invite_code text not null unique default upper(encode(gen_random_bytes(6), 'hex')),
  created_at timestamptz not null default now()
);

create table if not exists public.server_members (
  server_id uuid not null references public.servers(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null default 'member' check (role in ('owner','admin','member')),
  joined_at timestamptz not null default now(),
  primary key (server_id, user_id)
);

create table if not exists public.channels (
  id uuid primary key default gen_random_uuid(),
  server_id uuid not null references public.servers(id) on delete cascade,
  name text not null check (char_length(name) between 1 and 48),
  kind text not null default 'text' check (kind in ('text','voice')),
  created_by uuid not null references auth.users(id),
  created_at timestamptz not null default now(),
  unique(server_id, name)
);

create table if not exists public.messages (
  id uuid primary key default gen_random_uuid(),
  channel_id uuid not null references public.channels(id) on delete cascade,
  author_id uuid not null references auth.users(id) on delete cascade,
  content text not null check (char_length(content) between 1 and 4000),
  created_at timestamptz not null default now()
);
create index if not exists messages_channel_created_idx on public.messages(channel_id, created_at);

create table if not exists public.friendships (
  id uuid primary key default gen_random_uuid(),
  requester_id uuid not null references auth.users(id) on delete cascade,
  addressee_id uuid not null references auth.users(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','accepted','blocked')),
  created_at timestamptz not null default now(),
  check (requester_id <> addressee_id),
  unique(requester_id, addressee_id)
);

create table if not exists public.dm_messages (
  id uuid primary key default gen_random_uuid(),
  friendship_id uuid not null references public.friendships(id) on delete cascade,
  author_id uuid not null references auth.users(id) on delete cascade,
  content text not null check (char_length(content) between 1 and 4000),
  created_at timestamptz not null default now()
);
create index if not exists dm_messages_friendship_created_idx on public.dm_messages(friendship_id, created_at);

-- Create a profile automatically when a user signs up. Username can be changed later.
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public
as $$
declare base_name text;
begin
  base_name := coalesce(nullif(new.raw_user_meta_data->>'username',''), 'user_' || substr(new.id::text,1,8));
  insert into public.profiles(id, username, display_name)
  values(new.id, base_name, coalesce(nullif(new.raw_user_meta_data->>'display_name',''), base_name))
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
for each row execute procedure public.handle_new_user();

-- RLS is enabled on every user-facing table.
alter table public.profiles enable row level security;
alter table public.servers enable row level security;
alter table public.server_members enable row level security;
alter table public.channels enable row level security;
alter table public.messages enable row level security;
alter table public.friendships enable row level security;
alter table public.dm_messages enable row level security;

-- Profiles: signed-in users can view profiles; only the owner can edit their profile.
drop policy if exists "Profiles visible to signed-in users" on public.profiles;
create policy "Profiles visible to signed-in users" on public.profiles for select to authenticated using (true);
drop policy if exists "Users update own profile" on public.profiles;
create policy "Users update own profile" on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());

-- Server visibility and membership.
drop policy if exists "Members can view their servers" on public.servers;
create policy "Members can view their servers" on public.servers for select to authenticated
using (exists(select 1 from public.server_members sm where sm.server_id = id and sm.user_id = auth.uid()));
drop policy if exists "Signed-in users create servers" on public.servers;
create policy "Signed-in users create servers" on public.servers for insert to authenticated with check (owner_id = auth.uid());
drop policy if exists "Owners update servers" on public.servers;
create policy "Owners update servers" on public.servers for update to authenticated using (owner_id = auth.uid()) with check (owner_id = auth.uid());
drop policy if exists "Owners delete servers" on public.servers;
create policy "Owners delete servers" on public.servers for delete to authenticated using (owner_id = auth.uid());

drop policy if exists "Members can view memberships" on public.server_members;
create policy "Members can view memberships" on public.server_members for select to authenticated
using (exists(select 1 from public.server_members mine where mine.server_id = server_id and mine.user_id = auth.uid()));
drop policy if exists "Users can join as themselves" on public.server_members;
create policy "Users can join as themselves" on public.server_members for insert to authenticated with check (user_id = auth.uid() and role = 'member');
drop policy if exists "Users can leave or owners can remove" on public.server_members;
create policy "Users can leave or owners can remove" on public.server_members for delete to authenticated
using (user_id = auth.uid() or exists(select 1 from public.servers s where s.id = server_id and s.owner_id = auth.uid()));

-- Channels and messages are available only to server members.
drop policy if exists "Members view channels" on public.channels;
create policy "Members view channels" on public.channels for select to authenticated
using (exists(select 1 from public.server_members sm where sm.server_id = server_id and sm.user_id = auth.uid()));
drop policy if exists "Members create channels" on public.channels;
create policy "Members create channels" on public.channels for insert to authenticated
with check (created_by = auth.uid() and exists(select 1 from public.server_members sm where sm.server_id = server_id and sm.user_id = auth.uid() and sm.role in ('owner','admin')));
drop policy if exists "Admins delete channels" on public.channels;
create policy "Admins delete channels" on public.channels for delete to authenticated
using (exists(select 1 from public.server_members sm where sm.server_id = server_id and sm.user_id = auth.uid() and sm.role in ('owner','admin')));

drop policy if exists "Members read messages" on public.messages;
create policy "Members read messages" on public.messages for select to authenticated
using (exists(select 1 from public.channels c join public.server_members sm on sm.server_id = c.server_id where c.id = channel_id and sm.user_id = auth.uid()));
drop policy if exists "Members send messages as themselves" on public.messages;
create policy "Members send messages as themselves" on public.messages for insert to authenticated
with check (author_id = auth.uid() and exists(select 1 from public.channels c join public.server_members sm on sm.server_id = c.server_id where c.id = channel_id and sm.user_id = auth.uid()));
drop policy if exists "Authors delete own messages" on public.messages;
create policy "Authors delete own messages" on public.messages for delete to authenticated using (author_id = auth.uid());

-- Friend requests and private messages: only the two participants can see them.
drop policy if exists "Participants view friendships" on public.friendships;
create policy "Participants view friendships" on public.friendships for select to authenticated
using (requester_id = auth.uid() or addressee_id = auth.uid());
drop policy if exists "Users send friend requests" on public.friendships;
create policy "Users send friend requests" on public.friendships for insert to authenticated
with check (requester_id = auth.uid() and status = 'pending');
drop policy if exists "Addressee responds to request" on public.friendships;
create policy "Addressee responds to request" on public.friendships for update to authenticated
using (addressee_id = auth.uid()) with check (addressee_id = auth.uid());
drop policy if exists "Participants remove friendship" on public.friendships;
create policy "Participants remove friendship" on public.friendships for delete to authenticated
using (requester_id = auth.uid() or addressee_id = auth.uid());

drop policy if exists "Friends read direct messages" on public.dm_messages;
create policy "Friends read direct messages" on public.dm_messages for select to authenticated
using (exists(select 1 from public.friendships f where f.id = friendship_id and f.status = 'accepted' and (f.requester_id = auth.uid() or f.addressee_id = auth.uid())));
drop policy if exists "Friends send direct messages" on public.dm_messages;
create policy "Friends send direct messages" on public.dm_messages for insert to authenticated
with check (author_id = auth.uid() and exists(select 1 from public.friendships f where f.id = friendship_id and f.status = 'accepted' and (f.requester_id = auth.uid() or f.addressee_id = auth.uid())));

-- Enable realtime delivery for messages and memberships. Ignore if already published.
do $$
begin
  alter publication supabase_realtime add table public.messages;
exception when duplicate_object then null;
end $$;
do $$
begin
  alter publication supabase_realtime add table public.server_members;
exception when duplicate_object then null;
end $$;
