import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { PGlite } from '@electric-sql/pglite';
import { randomBytes } from 'node:crypto';
const hash=()=>randomBytes(32).toString('hex');
const a='11111111-1111-4111-8111-111111111111',b='22222222-2222-4222-8222-222222222222';
test('OAuth transactions, restricted RPCs and account grants',async()=>{
 const db=new PGlite();
 try{
 await db.exec(`create role anon; create role authenticated; create role service_role bypassrls;
 create schema auth; create table auth.users(id uuid primary key,raw_user_meta_data jsonb not null default '{}');
 create function auth.uid() returns uuid language sql stable as $$select nullif(current_setting('request.jwt.claim.sub',true),'')::uuid$$;`);
 for(const n of ['202612120001_imagevault_foundation.sql','202612120002_cloudflare_oauth.sql'])
 await db.exec(await readFile(new URL('../supabase/migrations/'+n,import.meta.url),'utf8'));
 await db.query('insert into auth.users(id) values($1),($2)',[a,b]);
 const state=hash(),proof=hash(),ticket=hash(),cipher='AQIDBA==',nonce=Buffer.alloc(12).toString('base64');
 await db.query('select public.iv_oauth_start($1,$2,$3)',[state,proof,a]);
 await db.exec('set role authenticated');
 await assert.rejects(db.query('select * from public.iv_oauth_consume($1)',[state]),/permission denied/i);
 await db.exec('reset role; set role service_role');
 assert.deepEqual((await db.query('select * from public.iv_oauth_consume($1)',[state])).rows,[{owner_id:a,proof}]);
 assert.equal((await db.query('select * from public.iv_oauth_consume($1)',[state])).rows.length,0);
 await db.query('select public.iv_oauth_stage($1,$2,$3,$4,$5)',[ticket,proof,a,cipher,nonce]);
 for (const [p,u] of [[hash(),a],[proof,b]]) assert.equal((await db.query('select * from public.iv_oauth_pending($1,$2,$3)',[ticket,p,u])).rows.length,0);
 assert.equal((await db.query('select * from public.iv_oauth_pending($1,$2,$3)',[ticket,proof,a])).rows.length,1);
 const args=[ticket,proof,a,'a'.repeat(32),'Test account',new Date(Date.now()+60000).toISOString(),['account.read'],cipher,nonce];
 const {rows:[linked]}=await db.query('select public.iv_oauth_link($1,$2,$3,$4,$5,$6,$7,$8,$9) id',args);
 await assert.rejects(db.query('select public.iv_oauth_link($1,$2,$3,$4,$5,$6,$7,$8,$9)',args),/OAUTH_SELECTION_EXPIRED/);
 assert.equal((await db.query('select * from public.iv_oauth_linked_secret($1,$2)',[b,linked.id])).rows.length,0);
 assert.equal((await db.query('select public.iv_oauth_unlink($1,$2,$3) result',[b,linked.id,cipher])).rows[0].result,false);
 assert.equal((await db.query('select public.iv_oauth_unlink($1,$2,$3) result',[a,linked.id,cipher])).rows[0].result,true);
 assert.equal((await db.query('select connection_status from public.cloudflare_connections where id=$1',[linked.id])).rows[0].connection_status,'disconnected');
 const expired=hash();
 await db.exec('reset role');
 await db.query("insert into imagevault_private.oauth_transactions(state_hash,user_id,browser_proof_hash,expires_at) values(decode($1,'hex'),$2,decode($3,'hex'),now()-interval '1 second')",[expired,a,proof]);
 assert.equal((await db.query('select * from public.iv_oauth_consume($1)',[expired])).rows.length,0);
 }finally{await db.close();}
});
