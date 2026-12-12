import { createClient } from "npm:@supabase/supabase-js@2.90.1";

const AUTH = 'https://dash.cloudflare.com/oauth2/';
const API = 'https://api.cloudflare.com/client/v4/';
const enc = new TextEncoder();
const dec = new TextDecoder();
const b64 = (x:Uint8Array)=>btoa(String.fromCharCode(...x));
const from64 = (x:string)=>Uint8Array.from(atob(x),(s)=>s.charCodeAt(0));
export const random = ()=>b64(crypto.getRandomValues(new Uint8Array(32))).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
export const digest=async(x:string)=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(x))),b=>b.toString(16).padStart(2,'0')).join('');
export class Fault extends Error { constructor(public code:string,public status=400){super(code);} }
export const opaque=(s:unknown):s is string=>typeof s==='string'&&/^[A-Za-z0-9_-]{43}$/.test(s);
export function env(k:string) { const v=Deno.env.get(k)?.trim(); if(!v)throw new Fault('setup_required',503); return v; }
function secureUrl(raw:string) {
  const url=new URL(raw);
  if(url.username||url.password||url.search||url.hash||!(url.protocol==='https:'||(url.protocol==='http:'&&['127.0.0.1','localhost'].includes(url.hostname)))) throw new Fault('setup_required',503);
  return url;
}
export function frontend(){ const url=secureUrl(env('IMAGEVAULT_APP_ORIGIN')); if(url.pathname!=='/')throw new Fault('setup_required',503);return url.origin; }
export function settings(){
 const id=env('CLOUDFLARE_OAUTH_CLIENT_ID'),secret=env('CLOUDFLARE_OAUTH_CLIENT_SECRET');
 const redirect=secureUrl(env('CLOUDFLARE_OAUTH_REDIRECT_URI')).href;
 const scopes=env('CLOUDFLARE_OAUTH_SCOPES').split(/\s+/);
 if(!scopes.includes('account.read')||scopes.some(s=>!/^[a-z0-9.-]+$/.test(s)||s!=='account.read'))throw new Fault('only_account_read_allowed_in_phase2',503);
 return {id,secret,redirect,scopes};
}
export function service() {return createClient(env('SUPABASE_URL'),env('SUPABASE_SERVICE_ROLE_KEY'),{auth:{persistSession:false,autoRefreshToken:false}});}
type DB=ReturnType<typeof service>;
export async function rpc(db:DB,name:string,args:Record<string,unknown>){
 const {data,error}=await db.rpc(name,args);
 if(error) {
   if(error.message==='OAUTH_ACCOUNT_ALREADY_CONNECTED')throw new Fault('account_already_connected',409);
   if(error.message==='OAUTH_RATE_LIMIT')throw new Fault('connect_rate_limit',429);
   if(error.message==='OAUTH_SELECTION_EXPIRED'||error.message==='OAUTH_TOKEN_EXPIRED')throw new Fault('selection_expired',409);
   throw new Fault('database_unavailable',503);
 }
 return data;
}
export function json(data:unknown,status=200,origin?:string) {
 return new Response(JSON.stringify(data),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Referrer-Policy':'no-referrer',...(origin?{'Access-Control-Allow-Origin':origin,'Access-Control-Allow-Methods':'POST, OPTIONS','Access-Control-Allow-Headers':'authorization, apikey, x-client-info, content-type','Vary':'Origin'}:{})}});
}
export function guarded(run:(r:Request,user:string,db:DB)=>Promise<unknown>){
 return async(r:Request)=>{
  let origin:string|undefined;
  try{
   const sender=r.headers.get('origin'); const allowed=frontend();
   if(sender && sender!==allowed)throw new Fault('origin_not_allowed',403);
   origin=sender??undefined;
   if(r.method==='OPTIONS')return json({},200,origin);
   if(r.method!=='POST')throw new Fault('method_not_allowed',405);
   const bearer=r.headers.get('authorization')?.match(/^Bearer ([\w.-]+)$/i)?.[1];
   if(!bearer)throw new Fault('unauthenticated',401);
   const db=service();
   const {data,error}=await db.auth.getUser(bearer);
   if(error||!data.user)throw new Fault('unauthenticated',401);
   return json(await run(r,data.user.id,db),200,origin);
  }catch(e){const er=e instanceof Fault?e:new Fault('request_failed',500);return json({error:er.code},er.status,origin);}
 };
}
export const authUrl=(s:ReturnType<typeof settings>,state:string)=>AUTH+'auth?'+new URLSearchParams({client_id:s.id,redirect_uri:s.redirect,response_type:'code',scope:s.scopes.join(' '),state});
export type Grant={ token:string; exp:string; scopes:string[] };
function basic(a:string,b:string){ const esc=(x:string)=>new URLSearchParams({v:x}).toString().slice(2);return btoa(esc(a)+':'+esc(b));}
export async function oauthPost(endpoint:'token'|'revoke',value:Record<string,string>){
 const s=settings();
 return await fetch(AUTH+endpoint,{method:'POST',headers:{Authorization:'Basic '+basic(s.id,s.secret),'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(value),redirect:'error',signal:AbortSignal.timeout(12000)});
}
export async function exchange(code:string):Promise<Grant>{
 const s=settings();
 const res=await oauthPost('token',{grant_type:'authorization_code',code,redirect_uri:s.redirect});
 if(!res.ok)throw new Fault('cloudflare_exchange_failed',502);
 const j=await res.json(),ttl=Number(j.expires_in);
 if(typeof j.access_token!=='string'||j.access_token.length<16||j.access_token.length>8192||String(j.token_type).toLowerCase()!=='bearer'||!Number.isFinite(ttl)||ttl<=0)throw new Fault('invalid_cloudflare_grant',502);
 const scopes=typeof j.scope==='string'?j.scope.split(/\s+/).filter(Boolean):s.scopes;
 return {token:j.access_token,exp:new Date(Date.now()+Math.min(ttl,86400)*1000).toISOString(),scopes};
}
async function key(){
 const raw=from64(env('IMAGEVAULT_ENCRYPTION_KEY'));
 if(raw.length!==32)throw new Fault('setup_required',503);
 return await crypto.subtle.importKey('raw',raw as BufferSource,'AES-GCM',false,['encrypt','decrypt']);
}
export async function seal(grant:Grant,user:string,context:string){
 const nonce=crypto.getRandomValues(new Uint8Array(12));
 const data=await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce,additionalData:enc.encode(user+':'+context)},await key(),enc.encode(JSON.stringify(grant)));
 return {data:b64(new Uint8Array(data)),nonce:b64(nonce)};
}
export async function unseal(row:{data:string;nonce:string},user:string,context:string):Promise<Grant>{
 const packed=await crypto.subtle.decrypt({name:'AES-GCM',iv:from64(row.nonce) as BufferSource,additionalData:enc.encode(user+':'+context)},await key(),from64(row.data) as BufferSource);
 return JSON.parse(dec.decode(packed));
}
export async function accounts(grant:Grant){
 if(Date.parse(grant.exp)<=Date.now())throw new Fault('grant_expired',409);
 const results:{id:string;name:string}[]=[];
 for(let page=1;page<=20;page++){
  const res=await fetch(API+'accounts?'+new URLSearchParams({page:String(page),per_page:'50'}),{headers:{Authorization:'Bearer '+grant.token},redirect:'error',signal:AbortSignal.timeout(10000)});
  if(res.status===401||res.status===403)throw new Fault('cloudflare_account_read_denied',403);
  if(!res.ok)throw new Fault('cloudflare_account_lookup_failed',502);
  const j=await res.json();
  if(j.success!==true||!Array.isArray(j.result))throw new Fault('cloudflare_account_lookup_failed',502);
  for(const a of j.result)if(typeof a.id==='string'&&/^[a-f0-9]{32}$/i.test(a.id)&&typeof a.name==='string')results.push({id:a.id,name:a.name.slice(0,180)});
  if(Number.isInteger(j.result_info?.total_pages)?page>=j.result_info.total_pages:j.result.length<50)return results;
 }
 throw new Fault('cloudflare_account_limit',502);
}

