import { Fault,guarded,oauthPost,rpc,unseal } from '../_shared/oauth.ts';
Deno.serve(guarded(async(request,user,db)=>{
 const input=await request.json().catch(()=>({}));
 if(typeof input.id!=='string'||!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(input.id))throw new Fault('invalid_account');
 const {data,error}=await db.from('cloudflare_connections').select('cloudflare_account_id').eq('id',input.id).eq('user_id',user).maybeSingle();
 if(error)throw new Fault('database_unavailable',503);
 if(!data)throw new Fault('account_not_found',404);
 const [row]=await rpc(db,'iv_oauth_linked_secret',{p_user:user,p_id:input.id});
 if(!row)throw new Fault('account_not_connected',409);
 const grant=await unseal(row,user,data.cloudflare_account_id);
 const valid=Date.parse(grant.exp)>Date.now();
 if(valid){const resp=await oauthPost('revoke',{token:grant.token,token_type_hint:'access_token'});if(!resp.ok)throw new Fault('cloudflare_revoke_failed',502);}
 const done=await rpc(db,'iv_oauth_unlink',{p_user:user,p_id:input.id,p_expected_data:row.data});
 if(!done)throw new Fault('connection_changed',409);
 return {disconnected:true};
}));
