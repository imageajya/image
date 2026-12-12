import { accounts,digest,Fault,guarded,opaque,rpc,seal,unseal } from '../_shared/oauth.ts';
Deno.serve(guarded(async(request,user,db)=>{
 const input=await request.json().catch(()=>({}));
 if(!opaque(input.proof)||!opaque(input.ticket))throw new Fault('selection_expired',409);
 const hash=await digest(input.ticket),proof=await digest(input.proof);
 const [row]=await rpc(db,'iv_oauth_pending',{p_ticket:hash,p_proof:proof,p_user:user});
 if(!row)throw new Fault('selection_expired',409);
 const grant=await unseal(row,user,hash),list=await accounts(grant);
 if(input.account_id===undefined)return {accounts:list.map(a=>({id:a.id,name:a.name,masked:'…'+a.id.slice(-6)})),diagnostics:{account_discovery:true,granted_scopes:grant.scopes,r2_provisioning:'not_enabled_in_phase2'}};
 const account=list.find(a=>a.id===input.account_id);
 if(!account)throw new Fault('account_not_authorized',403);
 const encrypted=await seal(grant,user,account.id);
 const id=await rpc(db,'iv_oauth_link',{p_ticket:hash,p_proof:proof,p_user:user,p_account:account.id,p_name:account.name,p_exp:grant.exp,p_scopes:grant.scopes,p_data:encrypted.data,p_nonce:encrypted.nonce});
 return {connection_id:id,account_name:account.name};
}));
