alter table analysis add column if not exists waived_count int not null default 0;
alter table analysis add column if not exists checks_json text not null default '[]';

alter table finding add column if not exists waived boolean not null default false;
alter table finding add column if not exists waiver_owner text;
alter table finding add column if not exists waiver_reason text;
alter table finding add column if not exists waiver_expires_at timestamptz;
create index if not exists idx_finding_analysis on finding(analysis_id);
