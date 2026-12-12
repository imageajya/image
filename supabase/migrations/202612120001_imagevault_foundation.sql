
begin;
create schema if not exists imagevault_private;
revoke all on schema imagevault_private from public, anon, authenticated;
grant usage on schema imagevault_private to service_role;
create table public.profiles (
 user_id uuid primary key references auth.users(id) on delete cascade,
 display_name text not null default '' check (length(display_name) <= 100),
 created_at timestamptz not null default now()
);
create table public.user_storage_settings (
 user_id uuid primary key references auth.users(id) on delete cascade,
 max_upload_bytes bigint not null default 10485760 check (max_upload_bytes between 1 and 104857600),
 created_at timestamptz not null default now()
);
create table imagevault_private.oauth_transactions (
 state_hash bytea primary key check(octet_length(state_hash)=32),
 user_id uuid not null references auth.users(id) on delete cascade,
 expires_at timestamptz not null, consumed_at timestamptz
);
create table public.cloudflare_connections (
 id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
 cloudflare_account_id text not null, account_name text not null,
 connection_status text not null default 'pending' check(connection_status in ('pending','connected','disconnected','error')),
 last_verified_at timestamptz, created_at timestamptz not null default now(),
 unique(id,user_id), unique(user_id,cloudflare_account_id)
);
create table imagevault_private.connection_secrets (
 connection_id uuid primary key, user_id uuid not null,
 encrypted_payload bytea not null, nonce bytea not null check(octet_length(nonce)=12),
 encryption_key_version integer not null check(encryption_key_version>0),
 foreign key(connection_id,user_id) references public.cloudflare_connections(id,user_id) on delete cascade
);
create table public.storage_buckets (
 id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
 connection_id uuid not null, bucket_name text not null, jurisdiction text not null default 'default',
 is_default boolean not null default false, status text not null default 'pending', created_at timestamptz not null default now(),
 foreign key(connection_id,user_id) references public.cloudflare_connections(id,user_id) on delete cascade,
 unique(id,user_id), unique(connection_id,bucket_name,jurisdiction)
);
create unique index one_default_bucket on public.storage_buckets(user_id) where is_default;
create table public.applications (
 id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
 name text not null check(length(trim(name)) between 1 and 120), description text, created_at timestamptz not null default now(),
 unique(id,user_id)
);
create table public.api_keys (
 id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
 application_id uuid not null, key_prefix text not null unique, name text not null,
 permissions text[] not null default '{}', status text not null default 'active' check(status in ('active','revoked')),
 last_used_at timestamptz, expires_at timestamptz, created_at timestamptz not null default now(),
 foreign key(application_id,user_id) references public.applications(id,user_id) on delete cascade, unique(id,user_id)
);
create table imagevault_private.api_key_secrets (
 key_id uuid primary key, user_id uuid not null, key_hash bytea not null unique check(octet_length(key_hash)=32),
 foreign key(key_id,user_id) references public.api_keys(id,user_id) on delete cascade
);
create table public.stored_images (
 id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
 bucket_id uuid not null, application_id uuid, object_key text not null, original_filename text not null,
 mime_type text not null, file_size bigint not null check(file_size>0),
 width int check(width>0), height int check(height>0),
 visibility text not null default 'private' check(visibility in ('private','public')),
 upload_status text not null default 'pending' check(upload_status in ('pending','verified','failed','deleted')),
 created_at timestamptz not null default now(),
 foreign key(bucket_id,user_id) references public.storage_buckets(id,user_id) on delete restrict,
 foreign key(application_id,user_id) references public.applications(id,user_id) on delete restrict, unique(bucket_id,object_key)
);
create table public.account_health (
 id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
 connection_id uuid not null, status text not null, checked_at timestamptz not null default now(),
 foreign key(connection_id,user_id) references public.cloudflare_connections(id,user_id) on delete cascade
);
create table public.upload_logs (
 id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
 event text not null, quantity bigint check(quantity>=0), created_at timestamptz not null default now()
);
create table public.storage_usage_logs (
 id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
 event text not null, quantity bigint check(quantity>=0), created_at timestamptz not null default now()
);
create table public.api_request_logs (
 id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
 event text not null, quantity bigint check(quantity>=0), created_at timestamptz not null default now()
);
create table public.audit_logs (
 id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
 event text not null, quantity bigint check(quantity>=0), created_at timestamptz not null default now()
);
create index cloudflare_connections_owner_recent on public.cloudflare_connections(user_id,created_at desc);
create index storage_buckets_owner_recent on public.storage_buckets(user_id,created_at desc);
create index applications_owner_recent on public.applications(user_id,created_at desc);
create index api_keys_owner_recent on public.api_keys(user_id,created_at desc);
create index stored_images_owner_recent on public.stored_images(user_id,created_at desc);
create index upload_logs_owner_recent on public.upload_logs(user_id,created_at desc);
create index storage_usage_logs_owner_recent on public.storage_usage_logs(user_id,created_at desc);
create index api_request_logs_owner_recent on public.api_request_logs(user_id,created_at desc);
create index audit_logs_owner_recent on public.audit_logs(user_id,created_at desc);
create index account_health_owner_recent on public.account_health(user_id,checked_at desc);
create index oauth_transactions_expires on imagevault_private.oauth_transactions(expires_at);
alter table public.profiles enable row level security;
revoke all on public.profiles from public, anon, authenticated;
grant select on public.profiles to authenticated;
grant all on public.profiles to service_role;
create policy own_profiles_read on public.profiles for select to authenticated using ((select auth.uid()) = user_id);
alter table public.user_storage_settings enable row level security;
revoke all on public.user_storage_settings from public, anon, authenticated;
grant select on public.user_storage_settings to authenticated;
grant all on public.user_storage_settings to service_role;
create policy own_user_storage_settings_read on public.user_storage_settings for select to authenticated using ((select auth.uid()) = user_id);
alter table public.cloudflare_connections enable row level security;
revoke all on public.cloudflare_connections from public, anon, authenticated;
grant select on public.cloudflare_connections to authenticated;
grant all on public.cloudflare_connections to service_role;
create policy own_cloudflare_connections_read on public.cloudflare_connections for select to authenticated using ((select auth.uid()) = user_id);
alter table public.storage_buckets enable row level security;
revoke all on public.storage_buckets from public, anon, authenticated;
grant select on public.storage_buckets to authenticated;
grant all on public.storage_buckets to service_role;
create policy own_storage_buckets_read on public.storage_buckets for select to authenticated using ((select auth.uid()) = user_id);
alter table public.applications enable row level security;
revoke all on public.applications from public, anon, authenticated;
grant select on public.applications to authenticated;
grant all on public.applications to service_role;
create policy own_applications_read on public.applications for select to authenticated using ((select auth.uid()) = user_id);
alter table public.api_keys enable row level security;
revoke all on public.api_keys from public, anon, authenticated;
grant select on public.api_keys to authenticated;
grant all on public.api_keys to service_role;
create policy own_api_keys_read on public.api_keys for select to authenticated using ((select auth.uid()) = user_id);
alter table public.stored_images enable row level security;
revoke all on public.stored_images from public, anon, authenticated;
grant select on public.stored_images to authenticated;
grant all on public.stored_images to service_role;
create policy own_stored_images_read on public.stored_images for select to authenticated using ((select auth.uid()) = user_id);
alter table public.account_health enable row level security;
revoke all on public.account_health from public, anon, authenticated;
grant select on public.account_health to authenticated;
grant all on public.account_health to service_role;
create policy own_account_health_read on public.account_health for select to authenticated using ((select auth.uid()) = user_id);
alter table public.upload_logs enable row level security;
revoke all on public.upload_logs from public, anon, authenticated;
grant select on public.upload_logs to authenticated;
grant all on public.upload_logs to service_role;
create policy own_upload_logs_read on public.upload_logs for select to authenticated using ((select auth.uid()) = user_id);
alter table public.storage_usage_logs enable row level security;
revoke all on public.storage_usage_logs from public, anon, authenticated;
grant select on public.storage_usage_logs to authenticated;
grant all on public.storage_usage_logs to service_role;
create policy own_storage_usage_logs_read on public.storage_usage_logs for select to authenticated using ((select auth.uid()) = user_id);
alter table public.api_request_logs enable row level security;
revoke all on public.api_request_logs from public, anon, authenticated;
grant select on public.api_request_logs to authenticated;
grant all on public.api_request_logs to service_role;
create policy own_api_request_logs_read on public.api_request_logs for select to authenticated using ((select auth.uid()) = user_id);
alter table public.audit_logs enable row level security;
revoke all on public.audit_logs from public, anon, authenticated;
grant select on public.audit_logs to authenticated;
grant all on public.audit_logs to service_role;
create policy own_audit_logs_read on public.audit_logs for select to authenticated using ((select auth.uid()) = user_id);
grant update(display_name) on public.profiles to authenticated;
create policy own_profile_name_update on public.profiles for update to authenticated
 using ((select auth.uid())=user_id) with check ((select auth.uid())=user_id);
alter table imagevault_private.oauth_transactions enable row level security;
revoke all on imagevault_private.oauth_transactions from public, anon, authenticated;
grant all on imagevault_private.oauth_transactions to service_role;
alter table imagevault_private.connection_secrets enable row level security;
revoke all on imagevault_private.connection_secrets from public, anon, authenticated;
grant all on imagevault_private.connection_secrets to service_role;
alter table imagevault_private.api_key_secrets enable row level security;
revoke all on imagevault_private.api_key_secrets from public, anon, authenticated;
grant all on imagevault_private.api_key_secrets to service_role;
create function imagevault_private.new_user() returns trigger language plpgsql security definer set search_path='' as $$
 begin
  insert into public.profiles(user_id,display_name) values(new.id,left(coalesce(new.raw_user_meta_data->>'display_name',''),100)) on conflict do nothing;
  insert into public.user_storage_settings(user_id) values(new.id) on conflict do nothing;
  return new;
 end
$$;
revoke all on function imagevault_private.new_user() from public, anon, authenticated;
create trigger imagevault_create_profile after insert on auth.users for each row execute function imagevault_private.new_user();
insert into public.profiles(user_id,display_name) select id,left(coalesce(raw_user_meta_data->>'display_name',''),100) from auth.users on conflict do nothing;
insert into public.user_storage_settings(user_id) select id from auth.users on conflict do nothing;
commit;

