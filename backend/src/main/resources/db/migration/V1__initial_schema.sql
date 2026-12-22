create table if not exists analysis (
  id uuid primary key,
  name text not null,
  sha256 text not null,
  verdict text not null,
  score int not null,
  k8s_version text not null default '1.32',
  created_at timestamptz not null default now()
);
alter table analysis add column if not exists k8s_version text not null default '1.32';

create table if not exists finding (
  analysis_id uuid not null references analysis(id) on delete cascade,
  severity text not null,
  rule text not null,
  resource text not null,
  message text not null
);
