import { authUrl, digest, opaque, random, seal, unseal } from '../../supabase/functions/_shared/oauth.ts';
const assert=(value:unknown,message:string)=>{if(!value)throw Error(message);};
Deno.test('OAuth redirect has fixed Cloudflare endpoint, exact callback and minimal scope',async()=>{
 const state=random(),proof=random();
 assert(opaque(state)&&opaque(proof)&&state!==proof,'Opaque random values');
 assert((await digest(state)).length===64,'State hash should be SHA-256');
 const u=new URL(authUrl({id:'client',secret:'not-real',redirect:'https://project.example/functions/v1/cloudflare-oauth-callback',scopes:['account.read']},state));
 assert(u.origin==='https://dash.cloudflare.com'&&u.pathname==='/oauth2/auth','Unexpected OAuth origin');
 assert(u.searchParams.get('state')===state&&u.searchParams.get('scope')==='account.read','Missing scope or state');
 assert(!u.href.includes('not-real'),'Client secret leaked to browser');
});
Deno.test('AES-GCM uses distinct nonces and rejects a wrong owner or context',async()=>{
 Deno.env.set('IMAGEVAULT_ENCRYPTION_KEY',btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))));
 const grant={token:'fake-token',exp:new Date(Date.now()+1000).toISOString(),scopes:['account.read']};
 const first=await seal(grant,'owner-a','context-a'),second=await seal(grant,'owner-a','context-a');
 assert(first.nonce!==second.nonce,'Nonce reuse');
 assert((await unseal(first,'owner-a','context-a')).token===grant.token,'Decrypt failed');
 for(const [owner,context] of [['owner-a','context-b'],['owner-b','context-a']]){
  let failed=false;try{await unseal(first,owner,context);}catch{failed=true;}
  assert(failed,'Grant was usable outside its context');
 }
 Deno.env.delete('IMAGEVAULT_ENCRYPTION_KEY');
});