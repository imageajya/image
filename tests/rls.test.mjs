import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { PGlite } from '@electric-sql/pglite';

test('Phase 1 migration and RLS isolate two users and block client writes', async () => {
  const db = new PGlite();
  try {
    await db.exec(`create role anon; create role authenticated; create role service_role bypassrls;
      create schema auth;
      create table auth.users(id uuid primary key,raw_user_meta_data jsonb not null default '{}');
      create function auth.uid() returns uuid language sql stable as $$select nullif(current_setting('request.jwt.claim.sub', true),'')::uuid$$;
      grant usage on schema auth to authenticated,anon;
      grant execute on function auth.uid() to authenticated,anon;`);
    const migration = await readFile(new URL('../supabase/migrations/202612120001_imagevault_foundation.sql',import.meta.url),'utf8');
    await db.exec(migration);
    const u='11111111-1111-4111-8111-111111111111',v='22222222-2222-4222-8222-222222222222';
    const c1='33333333-3333-4333-8333-333333333333', c2='44444444-4444-4444-8444-444444444444';
    await db.query('insert into auth.users(id,raw_user_meta_data) values($1,$2),($3,$4)',[u,{display_name:'Alice'},v,{display_name:'Bob'}]);
    await db.query("insert into public.cloudflare_connections(id,user_id,cloudflare_account_id,account_name) values($1,$2,'a','A'),($3,$4,'b','B')",[c1,u,c2,v]);
    await assert.rejects(db.query("insert into public.storage_buckets(user_id,connection_id,bucket_name) values($1,$2,'wrong')",[u,c2]),/foreign key/i);
    const tables=await db.query("select count(*)::int count from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname in ('public','imagevault_private') and c.relkind='r' and c.relrowsecurity");
    assert.equal(tables.rows[0].count,15);
    await db.exec("set role anon");
    await assert.rejects(db.query("select * from public.profiles"),/permission denied/i);
    await db.exec("reset role; set role authenticated");
    await db.query("select set_config('request.jwt.claim.sub',$1,false)",[u]);
    assert.deepEqual((await db.query("select display_name from public.profiles")).rows,[{display_name:'Alice'}]);
    assert.deepEqual((await db.query("select account_name from public.cloudflare_connections")).rows,[{account_name:'A'}]);
    assert.equal((await db.query("update public.profiles set display_name='Eve' where user_id=$1 returning user_id",[v])).rows.length,0);
    assert.equal((await db.query("update public.profiles set display_name='Alicia' where user_id=$1 returning user_id",[u])).rows.length,1);
    await assert.rejects(db.query("update public.profiles set user_id=$1 where user_id=$2",[v,u]),/permission denied/i);
    await assert.rejects(db.query("select * from imagevault_private.connection_secrets"),/permission denied/i);
    await assert.rejects(db.query("insert into public.stored_images default values"),/permission denied/i);
  } finally { await db.close(); }
});

