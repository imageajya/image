# ImageVault — Phase 2: Cloudflare OAuth

## Included
Four Supabase Edge Functions: cloudflare-oauth-start, cloudflare-oauth-callback, cloudflare-oauth-accounts and cloudflare-disconnect. The React workspace lists linked accounts, guides you through account consent and selection, and shows permission diagnostics. The OAuth callback does not require a Supabase JWT; the other three functions validate the signed-in user themselves using Supabase Auth. The server never sends the Cloudflare token to the browser.

State is single use and expires after ten minutes. Completion requires the signed-in owner, the originating tab's proof and a one-time callback ticket. Cloudflare account IDs are rechecked against Cloudflare during selection. The access token is encrypted with AES-256-GCM and associated with the owner and grant/account identifier. Refresh tokens are not stored in this phase; after expiry, reconnect. A single consent links one selected account. Disconnect revokes the current access token if still valid and deletes the local credential, not buckets or images.

## Development setup (not performed on any live account)
1. Select a development Supabase project, complete Phase 1 Auth setup, and apply both migrations. Deploy all four functions with the JWT gateway setting in supabase/config.toml. Keep the private schema outside exposed API schemas.
2. Use the Supabase callback URL: https://YOUR-DEV-PROJECT.supabase.co/functions/v1/cloudflare-oauth-callback . Register it exactly in Cloudflare Dashboard → Manage Account → OAuth clients. Select Authorization Code, response type code, client_secret_basic, and Account Read only. Confirm its ID in your account with Cloudflare's current List OAuth Scopes endpoint. The published catalog documents account.read. Do not request R2, token creation or unrelated permissions for this phase.
3. In Supabase Edge Function secrets configure CLOUDFLARE_OAUTH_CLIENT_ID, CLOUDFLARE_OAUTH_CLIENT_SECRET, CLOUDFLARE_OAUTH_REDIRECT_URI, CLOUDFLARE_OAUTH_SCOPES (account.read), IMAGEVAULT_APP_ORIGIN (exact origin, e.g. http://127.0.0.1:5173 for development), and IMAGEVAULT_ENCRYPTION_KEY (a securely generated base64 32-byte secret). Use the platform Supabase URL and service-role configuration only on the server. Store secrets in Supabase; do not paste them into chat, VITE variables or Git.
4. Sign into the development app and click Cloudflare accounts → Connect Cloudflare. Complete consent in the same tab. Verify the account list, select the intended account and test disconnect. Test denying consent and a second user separately. Check all Supabase and Cloudflare endpoints on a development account before production.

Sources: [Create an OAuth client](https://developers.cloudflare.com/fundamentals/oauth/create-an-oauth-client/), [OAuth endpoints](https://developers.cloudflare.com/fundamentals/oauth/integrate-with-cloudflare/), [List OAuth Scopes](https://developers.cloudflare.com/api/iam/oauth-scopes/methods/list/).

Phase 3 (R2 provisioning), real provider verification, production deployment, key rotation and a scheduled purge for inactive users' expired encrypted staging records are not enabled. The start function cleans expired records for the current user. Before public launch, configure a database job to purge expired staging records globally according to your retention policy.

