import { createClient } from '@supabase/supabase-js';
const url = import.meta.env.VITE_SUPABASE_URL?.trim();
const key = import.meta.env.VITE_SUPABASE_ANON_KEY?.trim();
function safePublicKey(value?: string) {
  if (value?.startsWith('sb_publishable_')) return true;
  try {
    const part = value?.split('.')[1];
    if (!part) return false;
    const padded = part.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(part.length / 4) * 4, '=');
    return JSON.parse(atob(padded)).role === 'anon';
  } catch { return false; }
}
function safeEndpoint(value?: string) {
  try { const u = new URL(value || ''); return !u.username && !u.password && !u.search && !u.hash && u.pathname === '/' && (u.protocol === 'https:' || (u.protocol === 'http:' && ['localhost','127.0.0.1'].includes(u.hostname))); }
  catch { return false; }
}
export const supabase = url && key && safeEndpoint(url) && safePublicKey(key)
  ? createClient(url, key, { auth: { flowType:'pkce', autoRefreshToken:true, detectSessionInUrl:false, persistSession:true } })
  : null;

