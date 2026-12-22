create table if not exists simulation (
  id uuid primary key,
  team text not null,
  created_by text not null,
  name text not null,
  k8s_version text not null default '1.33',
  status text not null,
  baseline_sha256 text not null,
  candidate_sha256 text not null,
  summary text not null default '',
  events_json text not null default '[]',
  namespace_name text,
  deadline_at timestamptz,
  started_at timestamptz,
  finished_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists idx_simulation_status_created on simulation(status, created_at asc);
create index if not exists idx_simulation_team_created on simulation(team, created_at desc);

create table if not exists simulation_payload (
  simulation_id uuid primary key references simulation(id) on delete cascade,
  baseline_yaml text not null,
  candidate_yaml text not null,
  expires_at timestamptz not null
);

-- Create least-privilege role for the simulation worker if permitted.
do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'risk_worker') then
    create role risk_worker login password 'local-worker-only';
  end if;
exception when insufficient_privilege then
  null;
end $$;

grant usage on schema public to risk_worker;
grant select, update on simulation to risk_worker;
grant select, delete on simulation_payload to risk_worker;
grant insert on audit_log to risk_worker;
grant usage, select on sequence audit_log_id_seq to risk_worker;
