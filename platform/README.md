# Daydream Hotel 2.0 · integration candidates

These binaries are for isolated testing. Both channels are built and tested from one revision. Neither channel is approved for a production installation. No automatic deployment or migration of an existing hotel is performed.

## Scope

The hotel process owns the PostgreSQL schema, memberships, application catalog, publication checks, reviews, revisioned records and recovery points. Each web process serves one product and handles a separate external authorization code flow. The external login test uses a synthetic signing issuer. Use an isolated origin per product. All services bind to loopback. Only a trusted TLS proxy may reach a web process. Keep the hotel RPC and identity services private. Do not distribute CLIENT_KEY to a browser, native client or user. Its holder is a trusted authentication service for that product.

## Test configuration

- Use an empty PostgreSQL 17 test database bound to 127.0.0.1. Set DATABASE_URL and a new HOTEL_ID UUID, plus distinct randomly generated KEY_TRAVELER, KEY_STUDIO and KEY_ADMIN values of at least 32 random bytes each. Omit unused keys. Start hotel. The default address is 127.0.0.1:4920. Read /health and /ready before starting the product processes. The schema is embedded. Restart with the same instance ID.
- A database owner must provision a traveler with a stable subject from the one pinned issuer and a display name. Only individually assigned creator or operator accounts can use the corresponding product. Never switch issuer or reuse a product key across instances.
- Web hosting is off until an administrator sets ENABLE_WEB=1 for the chosen executable. Unpack the matching web archive into WEB_ROOT. Supply CLIENT_KEY for this process only, HOTEL_ID, HOTEL_ENTRY pointing at the private hotel gateway without trailing slash, PUBLIC_ORIGIN pointing at the HTTPS web origin without trailing slash, OIDC_CLIENT, OIDC_ISSUER, OIDC_AUTHORIZE, OIDC_TOKEN and OIDC_JWKS. Use a trusted separate authorization gateway and protected token and key routes. Register the exact public origin plus /client/callback with S256 for the appropriate public client. There is no password grant. No direct public Rauthy or Forgejo listeners.
- Bind overrides use HOTEL_BIND. Default loopback ports for traveler, studio and admin are 4931, 4932 and 4933. Serve at the origin root. Do not share origins, certificates with untrusted hosts, cookies or proxy headers. Terminate TLS at the trusted proxy. Enforce rate and size limits and redact query strings. Closing a process forgets sessions. No refresh tokens are persisted.
- For local development use VITE_PRODUCT=traveler with pnpm --filter @daydream/web exec vite --config v2/vite.config.mjs. Use the matching local origin in the authorization client configuration. The same components and /client routes handle live and development traffic. Only a development build accepts layout and input query overrides.

## Verification and limits

Run bash platform/ci.sh via Compatibility for the pinned GitHub revision. It tests the packaged executables in a fresh directory and separate test schema, then produces SHA256SUMS. Verify before extracting. Retain the previous directory and matching database snapshot. Stop writes before making a consistent test copy. Never reuse credentials or run restore tests against live data.

Checkpoints apply only to dream records. They do not back up all hotel data. Revisions share two checked copies of each payload within one database. This does not protect against loss of the database. Deletions prevent restoration of older values. Test data only. The build queue requires a separately verified build result. Full source builds, native isolation, all SDK capabilities, instance migration and independent production qualification remain outstanding.
