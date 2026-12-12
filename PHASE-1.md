# ImageVault Phase 1 implementation

## Deliverables
- React/TypeScript/Vite app, responsive light UI, public routes and authenticated workspace shell.
- Supabase email registration, confirmation callback, sign-in, password recovery/reset, logout and self-service profile. Dashboard uses real SQL row counts, with loading and error states.
- The database migration defines 13 requested product tables: 12 in public plus oauth_transactions in a private schema. Two additional private tables hold encrypted Cloudflare credentials and API key hashes for later phases; no credential handling is enabled in Phase 1.
- RLS enables owner-only reads on metadata and profile-name updates only. Privileged writes and private storage are reserved for the backend. Composite foreign keys enforce ownership across related records.
- No Edge Function is required for Phase 1; no function, OAuth client or Cloudflare resources were deployed. Later feature pages show setup status, not fake metrics or mock uploads.
- Required frontend env: VITE_SUPABASE_URL, VITE_SUPABASE_ANON_KEY (public only).

## Before marking the live integration ready
- Apply the migration in a development Supabase project and confirm the profile trigger, RLS with two separate users, and non-exposure of the private schema.
- Use the same browser and origin to register, confirm email, sign in, change display name, sign out, request reset, open the reset link, set a new password and sign in again.
- Verify unconfigured and unauthenticated states explicitly. Do not stage Cloudflare OAuth until Phase 2 is requested.

No hosted project was connected or modified. The migration and tests run locally; email delivery and real provider connection require a configured development Supabase project.


## Checks completed on this Windows PC
- npm install wrote package-lock.json.
- npm run build passed (TypeScript and production Vite bundle).
- npm test passed (migration + two-user isolation, anonymous deny, owner-only update, ownership FK and protected credential schema).
- node tests/browser.mjs passed (landing, setup-required registration, dashboard redirect, invalid recovery-link handling, desktop and 390/320px layouts).
- Build rejected a dummy private Supabase key; normal build then passed.
- No live auth email, hosted database mutation, deployment or Cloudflare API request was performed.
