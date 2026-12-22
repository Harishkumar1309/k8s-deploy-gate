alter table analysis add column if not exists team text not null default 'default';
alter table analysis add column if not exists created_by text not null default 'local-dev';
create index if not exists idx_analysis_team_created on analysis(team, created_at desc);

create table if not exists waiver (
  id uuid primary key,
  team text not null,
  rule text not null,
  resource text not null,
  owner text not null,
  reason text not null,
  expires_at timestamptz not null,
  created_by text not null,
  created_at timestamptz not null default now(),
  revoked_at timestamptz,
  revoked_by text
);
create index if not exists idx_waiver_team_active on waiver(team, expires_at) where revoked_at is null;

create table if not exists audit_log (
  id bigserial primary key,
  actor text not null,
  team text,
  action text not null,
  target_type text not null,
  target_id text,
  detail text not null,
  created_at timestamptz not null default now()
);
create index if not exists idx_audit_team_created on audit_log(team, created_at desc);
