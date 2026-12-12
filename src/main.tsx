import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter, Link, NavLink, Navigate, Outlet, Route, Routes, useNavigate } from 'react-router-dom';
import { useForm } from 'react-hook-form';
import { z } from 'zod';
import { zodResolver } from '@hookform/resolvers/zod';
import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from '@tanstack/react-query';
import type { Session } from '@supabase/supabase-js';
import { ArrowRight, Box, Cloud, Command, Database, Fingerprint, Image, KeyRound, LayoutGrid, Menu, Settings, Shield, UploadCloud, UserRound, X, ChartNoAxesCombined, ScrollText, Code2, AppWindow } from 'lucide-react';
import { supabase } from './supabase';
import { CloudflareAccounts } from './CloudflareAccounts';
import './styles.css';

const redirects = { login:'/login', reset:'/reset-password', dashboard:'/dashboard' };
const navigation = [
 ['Overview','',LayoutGrid],['Cloudflare accounts','accounts',Cloud],['R2 buckets','buckets',Database],
 ['Image library','images',Image],['Upload center','upload',UploadCloud],['Applications','applications',AppWindow],
 ['API keys','keys',KeyRound],['API documentation','docs',Code2],['Storage analytics','storage',ChartNoAxesCombined],
 ['API analytics','analytics',ChartNoAxesCombined],['Activity logs','activity',ScrollText],
 ['Security','security',Shield],['Settings','settings',Settings],['Profile','profile',UserRound],
] as const;
const Logo = () => <Link className="logo" to="/"><span><Command size={19}/></span>ImageVault</Link>;
const Setup = () => <div className="notice"><strong>Setup required</strong><p>Connect a Supabase project to enable authentication. Add its project URL and public publishable or anon key to <code>.env.local</code>. Never use a service-role key here.</p></div>;
const Footer = () => <footer><span>ImageVault</span><div><Link to="/privacy">Privacy</Link><Link to="/terms">Terms</Link></div></footer>;
function Landing() { return <><header className="top"><Logo/><nav><Link to="/features">Features</Link><Link to="/docs">API docs</Link><Link className="sign" to="/login">Sign in</Link><Link className="button" to="/register">Get started <ArrowRight size={15}/></Link></nav></header><main className="landing"><section className="hero"><div><span className="eyebrow"><Shield size={14}/> Storage you control</span><h1>One home for<br/>your images.</h1><p>One API. Multiple cloud accounts. Unified image storage. Build your applications around a private image library, backed by your own Cloudflare R2 accounts.</p><div className="actions"><Link to="/register" className="button">Create an account <ArrowRight size={16}/></Link><Link to="/features" className="button secondary">Explore features</Link></div></div><aside className="diagram"><div className="diagram-head"><span className="mark"><Box size={20}/></span><div><strong>ImageVault workspace</strong><div className="muted">Architecture preview</div></div></div><div className="diagram-line"><AppWindow size={19}/><span> Your application</span><small>Application API</small></div><div className="diagram-line"><Fingerprint size={19}/><span> Private by default</span><small>Access controls</small></div><div className="diagram-line"><Cloud size={19}/><span> Cloudflare R2</span><small>Your cloud account</small></div></aside></section><section className="features"><h2>A foundation for private image hosting</h2><div className="cards">{[[Cloud,'Your cloud accounts','Connect independently authorized R2 accounts. Cloudflare integration is planned for later phases.'],[Shield,'Private by default','User-owned data is protected by database access policies.'],[Code2,'A unified API','The API and signed upload routes will be enabled in later phases.']].map(([Icon,title,desc])=>{const Glyph=Icon as typeof Cloud;return <article className="card" key={String(title)}><Glyph size={22}/><h3>{String(title)}</h3><p>{String(desc)}</p></article>})}</div></section></main><Footer/></>; }
const credentials = z.object({email:z.email('Enter a valid email address.'),password:z.string(),name:z.string().trim().max(100)});
type Credentials=z.infer<typeof credentials>;
type Mode='login'|'register'|'forgot'|'reset';
const copy:Record<Mode,[string,string]>={
 login:['Welcome back','Sign in to your workspace.'], register:['Create an account','Set up your ImageVault workspace.'], forgot:['Forgot your password?','Enter the email address on your account.'], reset:['Set a new password','Use at least 12 characters.']};
function AuthForm({mode,session,recovery}:{mode:Mode;session:Session|null;recovery:boolean}) {
  const navigate=useNavigate(); const [feedback,report]=useState<{error:boolean;text:string}|null>(null);
  const schema=credentials.extend({email:mode==='reset'?z.string():z.email('Enter a valid email address.'),password: mode==='forgot'?z.string():z.string().min(mode==='login'?1:12,mode==='login'?'Enter your password.':'Use at least 12 characters.')});
  const form=useForm<Credentials>({resolver:zodResolver(schema),defaultValues:{email:'',password:'',name:''}});
  async function submit(v:Credentials) {
    if(!supabase) return;
    report(null);
    try {
      if (mode==='login') {
        const {error}=await supabase.auth.signInWithPassword({ email:v.email,password:v.password }); if(error) throw error; navigate('/dashboard',{replace:true});
      } else if(mode==='register'){
        const {data,error}=await supabase.auth.signUp({email:v.email,password:v.password,options:{data:{display_name:v.name},emailRedirectTo:location.origin+'/auth/callback'}}); if(error) throw error;
        if(data.session) navigate('/dashboard',{replace:true}); else report({error:false,text:'Check your email for the verification link.'});
      } else if (mode==='forgot'){
        const {error}=await supabase.auth.resetPasswordForEmail(v.email,{redirectTo:location.origin+'/auth/recovery'}); if(error) throw error;
        report({error:false,text:'If that address is registered, a reset email is on its way.'});
      } else {
        if(!session || !recovery) return;
        const {error}=await supabase.auth.updateUser({password:v.password}); if(error) throw error; const {error:logoutError}=await supabase.auth.signOut({scope:'local'}); if(logoutError) throw logoutError; navigate('/login',{replace:true});
      }
    } catch(e){const err=e as {code?:string}; const messages:Record<string,string>={invalid_credentials:'Email or password is incorrect.',email_not_confirmed:'Verify your email before signing in.',over_email_send_rate_limit:'Too many emails requested. Try again later.',weak_password:'Choose a stronger password.',same_password:'Choose a different password.'}; report({error:true,text:messages[err.code||'']??'The request could not be completed. Please try again.'});}
  }
  const canSubmit=!!supabase&&(mode!=='reset'||!!session&&recovery);
  return <main className="auth"><Logo/><section className="auth-card"><h1>{copy[mode][0]}</h1><p>{copy[mode][1]}</p>{!supabase&&<Setup/>}{supabase&&mode==='reset'&&!canSubmit&&<div className="notice">Open the reset link from your email, or <Link to="/forgot-password">request a new link</Link>.</div>}
  <form onSubmit={form.handleSubmit(submit)}>
  {mode==='register'&&<label>Display name<input autoComplete="name" maxLength={100} {...form.register('name')}/></label>}
  {mode!=='reset'&&<label>Email<input type="email" required autoComplete="email" {...form.register('email')}/></label>}
  {mode!=='forgot'&&<label>Password<input required type="password" autoComplete={mode==='login'?'current-password':'new-password'} {...form.register('password')}/></label>}
  {Object.values(form.formState.errors).map((e,i)=><p className="error" role="alert" key={i}>{e.message}</p>)}
  {feedback&&<div className={feedback.error?'error':'notice'} role={feedback.error?'alert':'status'}>{feedback.text}</div>}
  <button className="button full" disabled={!canSubmit||form.formState.isSubmitting}>{form.formState.isSubmitting?'Please wait…':({login:'Sign in',register:'Create account',forgot:'Send reset link',reset:'Update password'})[mode]}</button>
  </form><div className="form-links">{mode==='login'?<><Link to="/forgot-password">Forgot password?</Link><Link to="/register">Create account</Link></>:<Link to="/login">Back to sign in</Link>}</div></section></main>;
}
let currentExchange:{code:string; result:ReturnType<NonNullable<typeof supabase>['auth']['exchangeCodeForSession']>}|null=null;
function Callback({recovery,activateRecovery}:{recovery:boolean;activateRecovery:()=>void}) {
 const nav=useNavigate(); const [error,setError]=useState('');
 useEffect(()=>{ let active=true; const client=supabase; const code=new URLSearchParams(location.search).get('code');
 if(!client||!code){setError('Missing or expired verification link. Open the link in the browser that requested it.');return;}
 if(currentExchange?.code!==code) currentExchange={code,result:client.auth.exchangeCodeForSession(code)};
 currentExchange.result.then(({error})=>{if(!active)return;if(error){setError('This link could not be verified. Request a fresh link and use the same browser that requested it.');return;}if(recovery)activateRecovery();nav(recovery?redirects.reset:redirects.dashboard,{replace:true});}).catch(()=>{if(active)setError('Verification failed. Please try again.');}); return ()=>{active=false;};
 },[activateRecovery,nav,recovery]); return <main className="auth"><Logo/><section className="auth-card"><h1>Verify your link</h1><p role="status">{error||'Verifying your link…'}</p>{error&&<Link to="/login">Back to sign in</Link>}</section></main>;
}
function Shell({session}:{session:Session}) {
 const [open,setOpen]=useState(false); const [feedback,setFeedback]=useState(''); const client=useQueryClient(); const nav=useNavigate();
 async function signOut(){const {error}=await supabase!.auth.signOut();if(error){setFeedback('Could not sign out. Try again.');return;}client.clear();nav('/login',{replace:true});}
 return <div className="shell"><aside className={'sidebar '+(open?'expanded':'')} id="workspace-navigation"><Logo/><button className="mobile-close" onClick={()=>setOpen(false)} aria-label="Close navigation"><X/></button><div className="workspace"><span className="mark"><Box size={18}/></span><div><strong>My workspace</strong><small>ImageVault</small></div></div><p className="nav-label">WORKSPACE</p><nav>{navigation.map(([label,path,Icon])=><NavLink key={path} to={path?'/dashboard/'+path:'/dashboard'} end={!path} onClick={()=>setOpen(false)}><Icon size={17}/>{label}</NavLink>)}</nav></aside><div className="workspace-main"><header className="bar"><button className="hamburger" onClick={()=>setOpen(true)} aria-label="Open navigation" aria-expanded={open} aria-controls="workspace-navigation"><Menu/></button><span>Workspace</span><div><span className="user-email">{session.user.email}</span><button className="button secondary" onClick={signOut}>Sign out</button></div></header>{feedback&&<p role="alert" className="error">{feedback}</p>}<main className="panel"><Outlet context={session}/></main></div></div>;
}
function Overview({session}:{session:Session}) {
 const stats=useQuery({queryKey:['overview',session.user.id],queryFn:async()=>{
   const tables=['cloudflare_connections','storage_buckets','stored_images','applications'];
   const values=await Promise.all(tables.map(async t=>{const {count,error}=await supabase!.from(t).select('id',{count:'exact',head:true}).eq('user_id',session.user.id);if(error)throw error;return count??0;}));
   return values;
 }, retry:false});
 return <><span className="eyebrow">WORKSPACE OVERVIEW</span><h1>Image storage at a glance</h1><p className="muted">Real counts from your workspace. No demo data.</p>{stats.isError&&<div className="notice">Workspace data is unavailable. Check that the database migration has been applied. <button className="text-button" onClick={()=>stats.refetch()}>Try again</button></div>}<div className="metric-grid">{['Connected accounts','Storage buckets','Images','Applications'].map((m,i)=><article className="card" key={m}><small>{m}</small><strong>{stats.isPending?'…':stats.data?.[i]??'—'}</strong></article>)}</div><div className="card"><span className="eyebrow">PHASE 1</span><h2>Your workspace is set up</h2><p>Connect a Cloudflare account to discover authorized storage accounts. R2 uploads and image delivery are not enabled yet.</p><Link to="/dashboard/profile">Manage your profile <ArrowRight size={14}/></Link></div></>;
}
function Profile({session,settings=false}:{session:Session;settings?:boolean}) {
 const queryClient=useQueryClient(),id=session.user.id;
 const [name,setName]=useState(''),[msg,setMsg]=useState(''),[busy,setBusy]=useState(false);
 const key=['profile',id];
 const q=useQuery({queryKey:key,queryFn:async()=>{const {data,error}=await supabase!.from('profiles').select('display_name').eq('user_id',id).single();if(error)throw error;return data;}});
 useEffect(()=>{if(q.data)setName(q.data.display_name||'');},[q.data]);
 async function save(e:React.FormEvent){e.preventDefault();setBusy(true);setMsg('');try{const {error}=await supabase!.from('profiles').update({display_name:name.trim()}).eq('user_id',id);if(error)throw error;await queryClient.invalidateQueries({queryKey:key});setMsg('Profile updated.');}catch{setMsg('Could not save your profile. Try again.');}finally{setBusy(false);}}
 return <><h1>{settings?'Account settings':'Profile'}</h1><p className="muted">Manage your ImageVault account.</p><section className="card profile"><p>Signed in as <strong>{session.user.email}</strong></p>{settings?<Link to="/forgot-password">Send a password reset email</Link>:q.isPending?<p role="status">Loading profile…</p>:q.isError?<p role="alert">Could not load your profile. Check the database migration.</p>:<form onSubmit={save}><label>Display name<input maxLength={100} value={name} onChange={e=>setName(e.target.value)}/></label><button className="button" disabled={busy}>{busy?'Saving…':'Save profile'}</button>{msg&&<p role="status">{msg}</p>}</form>}</section></>;
}
function Info({title,dashboard=false}:{title:string;dashboard?:boolean}){
 const info:Record<string,string>={'Features':'ImageVault is designed around independently authorized R2 accounts, private image delivery and a single integration API. In this phase, the account foundation is being set up.','Pricing':'Pricing and plan limits have not been announced.','API documentation':'The upload and image endpoints are not enabled in Phase 1. This page will document the actual routes and examples once the API is implemented.','Privacy':'A production privacy policy has not been published yet.','Terms':'Production terms have not been published yet.','Security':'Authentication uses Supabase Auth. Database policies isolate owner metadata and keep credentials out of browser-readable tables.'};
 return <>{!dashboard&&<header className="top"><Logo/><Link to="/login">Sign in</Link></header>}<section className={dashboard?'':'landing narrow'}><h1>{title}</h1><article className="card"><p>{info[title]??'This feature is not connected in Phase 1. No live data or success state is shown before its backend is available.'}</p></article></section>{!dashboard&&<Footer/>}</>;
}
const queryClient=new QueryClient();
function App(){
 const [session,setSession]=useState<Session|null>(null),[loading,setLoading]=useState(!!supabase),[recovery,setRecovery]=useState(false);
 const activateRecovery=React.useCallback(()=>setRecovery(true),[]);
 useEffect(()=>{if(!supabase)return;const {data}=supabase.auth.onAuthStateChange((event,next)=>{if(event==='PASSWORD_RECOVERY')setRecovery(true);if(event==='SIGNED_OUT'){setRecovery(false);queryClient.clear();}setSession(next);setLoading(false);});return ()=>data.subscription.unsubscribe();},[]);
 return <Routes><Route path="/" element={<Landing/>}/>{[['/features','Features'],['/pricing','Pricing'],['/docs','API documentation'],['/privacy','Privacy'],['/terms','Terms']].map(([route,title])=><Route key={route} path={route} element={<Info title={title}/>}/>)}
 {([['/login','login'],['/register','register'],['/forgot-password','forgot'],['/reset-password','reset']] as const).map(([route,mode])=><Route key={route} path={route} element={<AuthForm key={mode} mode={mode} session={session} recovery={recovery}/>}/>)}
 <Route path="/auth/callback" element={<Callback recovery={false} activateRecovery={activateRecovery}/>}/><Route path="/auth/recovery" element={<Callback recovery activateRecovery={activateRecovery}/>}/>
 <Route path="/dashboard" element={loading?<main className="auth" role="status">Checking session…</main>:session?<Shell session={session}/>:<Navigate replace to="/login"/>}>
 <Route index element={session?<Overview session={session}/>:null}/><Route path="profile" element={session?<Profile session={session}/>:null}/><Route path="settings" element={session?<Profile session={session} settings/>:null}/>
 <Route path="accounts" element={session?<CloudflareAccounts userId={session.user.id}/>:null}/>
 {navigation.filter(([,p])=>p&&p!=='profile'&&p!=='settings'&&p!=='accounts').map(([title,p])=><Route path={p} key={p} element={<Info title={title} dashboard/>}/>)}
 </Route><Route path="*" element={<Info title="Page not found"/>}/></Routes>;
}
createRoot(document.getElementById('root')!).render(<QueryClientProvider client={queryClient}><BrowserRouter><App/></BrowserRouter></QueryClientProvider>);

