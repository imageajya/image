
begin;
alter table imagevault_private.oauth_transactions add column browser_proof_hash bytea check(octet_length(browser_proof_hash)=32);
create table imagevault_private.cloudflare_pending_grants (
 ticket_hash bytea primary key check(octet_length(ticket_hash)=32),
 user_id uuid not null references auth.users(id) on delete cascade,
 proof_hash bytea not null check(octet_length(proof_hash)=32),
 encrypted_payload bytea not null, nonce bytea not null check(octet_length(nonce)=12),
 expires_at timestamptz not null
);
alter table imagevault_private.cloudflare_pending_grants enable row level security;
alter table public.cloudflare_connections add column oauth_expires_at timestamptz, add column oauth_granted_scopes text[] not null default '{}';
create function public.iv_oauth_start(p_state text,p_proof text,p_user uuid)
returns void language plpgsql security definer set search_path='' as $$
begin
 perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_user::text,0));
 delete from imagevault_private.oauth_transactions where user_id=p_user and expires_at<=now();
 delete from imagevault_private.cloudflare_pending_grants where user_id=p_user and expires_at<=now();
 if (select count(*) from imagevault_private.oauth_transactions where user_id=p_user and expires_at>now())>=6 then
  raise exception 'OAUTH_RATE_LIMIT';
 end if;
 insert into imagevault_private.oauth_transactions(state_hash,user_id,browser_proof_hash,expires_at)
 values(decode(p_state,'hex'),p_user,decode(p_proof,'hex'),now()+interval '10 minutes');
end $$;
create function public.iv_oauth_consume(p_state text)
returns table(owner_id uuid,proof text) language sql security definer set search_path='' as $$
 update imagevault_private.oauth_transactions
 set consumed_at=now()
 where state_hash=decode(p_state,'hex') and consumed_at is null and expires_at>now() and browser_proof_hash is not null
 returning user_id,encode(browser_proof_hash,'hex')
$$;
create function public.iv_oauth_stage(p_ticket text,p_proof text,p_user uuid,p_data text,p_nonce text)
returns void language sql security definer set search_path='' as $$
 insert into imagevault_private.cloudflare_pending_grants(ticket_hash,user_id,proof_hash,encrypted_payload,nonce,expires_at)
 values(decode(p_ticket,'hex'),p_user,decode(p_proof,'hex'),decode(p_data,'base64'),decode(p_nonce,'base64'),now()+interval '8 minutes')
$$;
create function public.iv_oauth_pending(p_ticket text,p_proof text,p_user uuid)
returns table(data text, nonce text) language sql security definer set search_path='' as $$
 select encode(g.encrypted_payload,'base64'),encode(g.nonce,'base64') from imagevault_private.cloudflare_pending_grants g
 where g.ticket_hash=decode(p_ticket,'hex') and g.proof_hash=decode(p_proof,'hex') and g.user_id=p_user and g.expires_at>now()
$$;
create function public.iv_oauth_link(p_ticket text,p_proof text,p_user uuid,p_account text,p_name text,p_exp timestamptz,p_scopes text[],p_data text,p_nonce text)
returns uuid language plpgsql security definer set search_path='' as $$
declare connection uuid;
begin
 if p_exp<=now() then raise exception 'OAUTH_TOKEN_EXPIRED'; end if;
 delete from imagevault_private.cloudflare_pending_grants where ticket_hash=decode(p_ticket,'hex')
 and proof_hash=decode(p_proof,'hex') and user_id=p_user and expires_at>now();
 if not found then raise exception 'OAUTH_SELECTION_EXPIRED'; end if;
 insert into public.cloudflare_connections(user_id,cloudflare_account_id,account_name,connection_status,last_verified_at,oauth_expires_at,oauth_granted_scopes)
 values(p_user,p_account,p_name,'connected',now(),p_exp,p_scopes)
 on conflict(user_id,cloudflare_account_id) do update set account_name=excluded.account_name,
 connection_status='connected',last_verified_at=now(),oauth_expires_at=excluded.oauth_expires_at,oauth_granted_scopes=excluded.oauth_granted_scopes
 where cloudflare_connections.connection_status='disconnected' or cloudflare_connections.oauth_expires_at<=now()
 returning id into connection;
 if connection is null then raise exception 'OAUTH_ACCOUNT_ALREADY_CONNECTED'; end if;
 insert into imagevault_private.connection_secrets(connection_id,user_id,encrypted_payload,nonce,encryption_key_version)
 values(connection,p_user,decode(p_data,'base64'),decode(p_nonce,'base64'),1)
 on conflict(connection_id) do update set encrypted_payload=excluded.encrypted_payload,nonce=excluded.nonce,encryption_key_version=1;
 return connection;
end $$;
create function public.iv_oauth_linked_secret(p_user uuid,p_id uuid)
returns table(data text, nonce text) language sql security definer set search_path='' as $$
 select encode(s.encrypted_payload,'base64'),encode(s.nonce,'base64') from imagevault_private.connection_secrets s
 where s.user_id=p_user and s.connection_id=p_id
$$;
create function public.iv_oauth_unlink(p_user uuid,p_id uuid,p_expected_data text)
returns boolean language plpgsql security definer set search_path='' as $$
begin
 delete from imagevault_private.connection_secrets where user_id=p_user and connection_id=p_id and encrypted_payload=decode(p_expected_data,'base64');
 if not found then return false; end if;
 update public.cloudflare_connections set connection_status='disconnected',oauth_expires_at=null,oauth_granted_scopes='{}'
 where user_id=p_user and id=p_id;
 return found;
end $$;
revoke all on function public.iv_oauth_start(text,text,uuid) from public, anon, authenticated;
grant execute on function public.iv_oauth_start(text,text,uuid) to service_role;
revoke all on function public.iv_oauth_consume(text) from public, anon, authenticated;
grant execute on function public.iv_oauth_consume(text) to service_role;
revoke all on function public.iv_oauth_stage(text,text,uuid,text,text) from public, anon, authenticated;
grant execute on function public.iv_oauth_stage(text,text,uuid,text,text) to service_role;
revoke all on function public.iv_oauth_pending(text,text,uuid) from public, anon, authenticated;
grant execute on function public.iv_oauth_pending(text,text,uuid) to service_role;
revoke all on function public.iv_oauth_link(text,text,uuid,text,text,timestamptz,text[],text,text) from public, anon, authenticated;
grant execute on function public.iv_oauth_link(text,text,uuid,text,text,timestamptz,text[],text,text) to service_role;
revoke all on function public.iv_oauth_linked_secret(uuid,uuid) from public, anon, authenticated;
grant execute on function public.iv_oauth_linked_secret(uuid,uuid) to service_role;
revoke all on function public.iv_oauth_unlink(uuid,uuid,text) from public, anon, authenticated;
grant execute on function public.iv_oauth_unlink(uuid,uuid,text) to service_role;
commit;

