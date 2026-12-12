import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';
import tailwind from '@tailwindcss/vite';

export default defineConfig(({ mode }) => {
  const key = loadEnv(mode, '.', 'VITE_').VITE_SUPABASE_ANON_KEY?.trim();
  if (key && !key.startsWith('sb_publishable_')) {
    let isAnon = false;
    try {
      const part = key.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
      isAnon = JSON.parse(atob(part.padEnd(Math.ceil(part.length / 4) * 4, '='))).role === 'anon';
    } catch { /* Only a valid publishable or legacy anon key is permitted. */ }
    if (!isAnon) throw new Error('VITE_SUPABASE_ANON_KEY must be a public publishable or legacy anon key. Never add a service key.');
  }
  return { plugins: [react(), tailwind()] };
});