# ImageVault

A React/Vite + Supabase foundation for private image hosting. This checkout implements **Phase 1 only**; Cloudflare OAuth, R2 uploads and application keys are not activated.

## Run locally

1. Install Node.js 22.12 or newer and run `npm ci`.
2. Copy `.env.example` to `.env.local`. Set `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY` (a public publishable or legacy anon key). No secret or service-role key belongs here. Without valid settings the UI intentionally shows Setup required.
3. Choose a **development** Supabase project. Review and apply `supabase/migrations/202612120001_imagevault_foundation.sql` in the SQL Editor, or via a linked Supabase CLI migration workflow. Do not paste private credentials into chat.
4. In Authentication settings enable email sign-up/verification and allow the exact URLs `http://127.0.0.1:5173/auth/callback` and `http://127.0.0.1:5173/auth/recovery`. Set the development Site URL accordingly. Keep the default confirmation link template or configure its PKCE equivalent. Open confirmation/reset mail in the same browser that initiated it.
5. Run `npm run dev` and open the printed local address. For production, configure equivalent HTTPS redirect URLs and serve the SPA fallback for direct routes. Review SMTP delivery, auth password policy and deployment configuration before accepting real users.

## Verification

- `npm run build` runs TypeScript checking and a production bundle.
- `npm test` applies the SQL to an isolated local PostgreSQL-compatible PGlite engine. It creates a minimal Supabase auth shim, tests two users and anon RLS, verifies cross-owner foreign keys and checks private secrets cannot be selected. It does not connect to any hosted project.
- Follow the browser acceptance checklist in PHASE-1.md for real Supabase email delivery, session and password-reset checks.

Source of truth: [Supabase React Auth](https://supabase.com/docs/guides/auth/quickstarts/react) and [Row Level Security](https://supabase.com/docs/guides/database/postgres/row-level-security).

