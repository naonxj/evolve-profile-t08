-- T08: server-only WebAuthn storage. No real personal data.
create table public.users (
  id uuid primary key default gen_random_uuid(),
  username text not null unique check (username ~ '^[a-z0-9][a-z0-9_-]{2,31}$'),
  created_at timestamptz not null default now()
);
create table public.passkeys (
  id text primary key check (length(id) between 1 and 4096),
  user_id uuid not null references public.users(id) on delete cascade,
  public_key text not null check (length(public_key) between 1 and 8192),
  counter bigint not null default 0 check (counter between 0 and 4294967295),
  name text not null check (length(btrim(name)) between 1 and 80),
  transports text[] not null default '{}',
  device_type text check (device_type in ('singleDevice','multiDevice')),
  backed_up boolean not null default false,
  created_at timestamptz not null default now(),
  last_used_at timestamptz
);
create index passkeys_user_id_idx on public.passkeys(user_id);
create table public.challenges (
  id uuid primary key default gen_random_uuid(),
  kind text not null check (kind in ('register','login','add_passkey')),
  challenge text not null unique,
  -- New-registration user_id is a pending UUID, not yet a users row.
  user_id uuid not null,
  username text not null,
  binding_hash text not null check (binding_hash ~ '^[0-9a-f]{64}$'),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default (now() + interval '5 minutes'),
  used_at timestamptz,
  check (expires_at > created_at)
);
create index challenges_expiry_idx on public.challenges(expires_at);
create table public.sessions (
  token_hash text primary key check (token_hash ~ '^[0-9a-f]{64}$'),
  user_id uuid not null references public.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default (now() + interval '2 hours'),
  revoked_at timestamptz,
  check (expires_at > created_at)
);
create index sessions_user_id_idx on public.sessions(user_id);
create index sessions_expiry_idx on public.sessions(expires_at);
create table public.private_records (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.users(id) on delete cascade,
  title text not null check (length(btrim(title)) between 1 and 100),
  content text not null,
  created_at timestamptz not null default now()
);
create index private_records_user_id_idx on public.private_records(user_id);

alter table public.users enable row level security;
alter table public.passkeys enable row level security;
alter table public.challenges enable row level security;
alter table public.sessions enable row level security;
alter table public.private_records enable row level security;

revoke all privileges on table
  public.users, public.passkeys, public.challenges, public.sessions, public.private_records
  from public, anon, authenticated;
grant select, insert, update, delete on table
  public.users, public.passkeys, public.challenges, public.sessions, public.private_records
  to service_role;
-- Intentionally no client RLS policies. The backend validates WebAuthn,
-- checks sessions and enforces record ownership before querying.
