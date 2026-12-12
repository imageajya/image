import { digest, exchange, Fault, frontend, json, opaque, random, rpc, seal, service } from '../_shared/oauth.ts';
Deno.serve(async(request)=>{
 let target:URL;
 try {target=new URL('/dashboard/accounts',frontend());}catch{return json({error:'setup_required'},503);}
 if(request.method!=='GET')return json({error:'method_not_allowed'},405);
 try{
  const incoming=new URL(request.url),state=incoming.searchParams.get('state');
  if(!opaque(state))throw new Fault('invalid_state');
  const db=service();
  const [transaction]=await rpc(db,'iv_oauth_consume',{p_state:await digest(state)});
  if(!transaction)throw new Fault('expired_or_replayed_state');
  if(incoming.searchParams.has('error'))throw new Fault('authorization_denied');
  const code=incoming.searchParams.get('code');
  if(!code||code.length>4096)throw new Fault('missing_authorization_code');
  const grant=await exchange(code),ticket=random(),hash=await digest(ticket);
  const encrypted=await seal(grant,transaction.owner_id,hash);
  await rpc(db,'iv_oauth_stage',{p_ticket:hash,p_proof:transaction.proof,p_user:transaction.owner_id,p_data:encrypted.data,p_nonce:encrypted.nonce});
  target.hash=new URLSearchParams({oauth_ticket:ticket}).toString();
 }catch(e){target.hash=new URLSearchParams({oauth_error:e instanceof Fault?e.code:'callback_failed'}).toString();}
 return new Response(null,{status:303,headers:{Location:target.href,'Cache-Control':'no-store','Referrer-Policy':'no-referrer'}});
});
