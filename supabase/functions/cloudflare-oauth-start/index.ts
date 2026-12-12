import { authUrl, digest, guarded, random, rpc, settings } from '../_shared/oauth.ts';
Deno.serve(guarded(async(_request,user,db)=>{
 const s=settings(),state=random(),proof=random();
 await rpc(db,'iv_oauth_start',{p_state:await digest(state),p_proof:await digest(proof),p_user:user});
 return {authorize_url:authUrl(s,state),proof};
}));
