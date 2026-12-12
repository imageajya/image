import {useState} from 'react';
import {useQuery,useQueryClient} from '@tanstack/react-query';
import {Cloud} from 'lucide-react';
import {supabase} from './supabase';
type Ticket={ticket:string;proof:string};
type Discovery={accounts:{id:string;name:string;masked:string}[];diagnostics:{granted_scopes:string[]}};
const messages:Record<string,string>={
 setup_required:'Set the Cloudflare OAuth and ImageVault secrets in your development Supabase project.',
 only_account_read_allowed_in_phase2:'Configure only the Account Read OAuth scope for Phase 2.',
 authorization_denied:'Cloudflare authorization was declined.',
 expired_or_replayed_state:'The connection link expired or was already used. Start again.',
 cloudflare_account_read_denied:'Cloudflare did not allow account discovery. Check your Account Read scope and membership.',
 cloudflare_exchange_failed:'Cloudflare rejected the authorization exchange. Check the client type, secret and exact callback URL.',
 selection_expired:'This account selection expired or was opened in another tab. Start again here.',
 grant_expired:'The Cloudflare authorization expired. Start a new connection.',
 account_already_connected:'This account is already connected.',
 account_not_authorized:'That account was not returned for your Cloudflare authorization.',
 cloudflare_revoke_failed:'Cloudflare could not revoke the authorization. The connection was not removed.',
 connect_rate_limit:'Too many attempts. Wait a few minutes before trying again.',
 database_unavailable:'The database or OAuth migration is not available.',
};
function consumeRedirect(){
 const params=new URLSearchParams(location.hash.slice(1));
 const ticket=params.get('oauth_ticket'),error=params.get('oauth_error');
 if(ticket||error){history.replaceState(history.state,'',location.pathname+location.search);}
 const proof=sessionStorage.getItem('imagevault.oauth.proof');
 return { error,ticket:ticket&&proof?{ticket,proof}:null,missingProof:!!ticket&&!proof };
}
async function invoke<T>(name:string,body:Record<string,unknown>):Promise<T>{
 const {data,error}=await supabase!.functions.invoke(name,{body});
 if(error){
   let code='';
   try{code=(await (error as {context:Response}).context.json()).error;}catch{}
   throw new Error(messages[code]||'Cloudflare connection request failed. Check your development project and try again.');
 }
 return data as T;
}
export function CloudflareAccounts({userId}:{userId:string}){
 const [initial]=useState(consumeRedirect);
 const [ticket,setTicket]=useState<Ticket|null>(initial.ticket),[busy,setBusy]=useState(false);
 const [status,setStatus]=useState(initial.error?(messages[initial.error]||'Cloudflare authorization did not finish.'):initial.missingProof?'Start and finish OAuth in the same browser tab.':'');
 const [disconnect,setDisconnect]=useState<string|null>(null);
 const client=useQueryClient(),key=['cf-connections',userId];
 const saved=useQuery({queryKey:key,queryFn:async()=>{
   const {data,error}=await supabase!.from('cloudflare_connections').select('id,cloudflare_account_id,account_name,connection_status,oauth_expires_at,oauth_granted_scopes').eq('user_id',userId).order('created_at');
   if(error)throw error; return data;
 },retry:false});
 const available=useQuery({queryKey:['cf-discovery',userId,ticket?.ticket],queryFn:()=>invoke<Discovery>('cloudflare-oauth-accounts',ticket!),enabled:!!ticket,retry:false});
 async function begin(){
   setBusy(true);setStatus('');
   try {const r=await invoke<{authorize_url:string;proof:string}>('cloudflare-oauth-start',{});
    const url=new URL(r.authorize_url); if(url.origin!=='https://dash.cloudflare.com'||url.pathname!=='/oauth2/auth')throw new Error('The authorization URL was invalid.');
    sessionStorage.setItem('imagevault.oauth.proof',r.proof);location.assign(url.href);
   }catch(e){setStatus((e as Error).message);setBusy(false);}
 }
 async function choose(id:string){
   if(!ticket)return;setBusy(true);setStatus('');
   try{const r=await invoke<{account_name:string}>('cloudflare-oauth-accounts',{...ticket,account_id:id});
    sessionStorage.removeItem('imagevault.oauth.proof');setTicket(null);setStatus('Connected: '+r.account_name);await client.invalidateQueries({queryKey:key});await client.invalidateQueries({queryKey:['overview',userId]});
   }catch(e){setStatus((e as Error).message);}finally{setBusy(false);}
 }
 async function unlink(id:string){
   setBusy(true);setStatus('');
   try{await invoke('cloudflare-disconnect',{id});setDisconnect(null);setStatus('Disconnected. Buckets and images were not deleted.');await client.invalidateQueries({queryKey:key});await client.invalidateQueries({queryKey:['overview',userId]});}
   catch(e){setStatus((e as Error).message);}finally{setBusy(false);}
 }
 const grants=available.data?.diagnostics.granted_scopes??Array.from(new Set(saved.data?.flatMap(a=>a.connection_status==='connected'&&Date.parse(a.oauth_expires_at||'')>Date.now()?a.oauth_granted_scopes:[])??[]));
 return <><span className="eyebrow">CLOUDFLARE INTEGRATION</span><h1>Cloudflare accounts</h1><p className="muted">Authorize account discovery. Each account you link needs its own consent; nothing is provisioned or deleted here.</p>
 {status&&<div role="status" className="notice">{status}</div>}
 <section className="card"><div className="diagram-head"><Cloud size={24}/><h2>Account connections</h2></div>
 <button className="button" disabled={busy} onClick={begin}>Connect Cloudflare</button>
 {saved.isPending&&<p role="status">Loading connections…</p>}{saved.isError&&<p role="alert">Could not load connections. Check that the OAuth migration has been applied.</p>}{saved.data?.length===0&&<p>No accounts connected.</p>}
 {saved.data?.map(a=>{const expired=a.connection_status==='connected'&&a.oauth_expires_at&&Date.parse(a.oauth_expires_at)<=Date.now();return <div className="diagram-line" key={a.id}><div><strong>{a.account_name}</strong><p>…{a.cloudflare_account_id.slice(-6)} · {expired?'Expired; reconnect to renew':a.connection_status}</p></div>{a.connection_status==='connected'&&(disconnect===a.id?<><button className="button secondary" disabled={busy} onClick={()=>unlink(a.id)}>Confirm disconnect</button><button className="text-button" onClick={()=>setDisconnect(null)}>Cancel</button></>:<button className="button secondary" onClick={()=>setDisconnect(a.id)}>Disconnect</button>)}</div>;})}
 {disconnect&&<p className="muted">Disconnect removes ImageVault authorization. Your Cloudflare buckets and images remain untouched.</p>}</section>
 {ticket&&<section className="card"><h2>Select an account</h2>{available.isPending&&<p role="status">Discovering authorized accounts…</p>}{available.error&&<p role="alert">{available.error.message}</p>}{available.data?.accounts.length===0&&<p>No authorized accounts returned.</p>}
 {available.data?.accounts.map(a=><div className="diagram-line" key={a.id}><div><strong>{a.name}</strong><p>{a.masked}</p></div><button className="button secondary" disabled={busy} onClick={()=>choose(a.id)}>Link account</button></div>)}
 <button className="text-button" onClick={()=>{setTicket(null);sessionStorage.removeItem('imagevault.oauth.proof');}}>Cancel selection</button></section>}
 <section className="card"><h2>Permission diagnostics</h2><p>Account discovery: {grants.includes('account.read')?'Account Read granted':'Account Read not yet verified'}</p><p>R2 object access, bucket management and API token provisioning: not requested in Phase 2.</p></section></>;
}

