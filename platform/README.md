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

## Native candidates

The Windows archive is portable. Keep the executable, product.txt and web directory together. Edge is required. Launching the executable starts the matching local Rust process on a random loopback port. The Android ARM64 packages embed the same local service. The Android build output is unsigned. The user-facing build numbers are targets. These are integration candidates.

Use a dedicated HTTPS entry origin per product in this build. Configure OIDC_NATIVE_CLIENT with a distinct public client registered for a loopback redirect at /client/callback and a variable port. The browser uses the authorization gateway directly for external login. Custom route headers and cookies on the native connection stay on that entry origin, so installations that require them inside the browser need the pending embedded authentication flow. No saved passwords. The current Windows shell has an ephemeral profile, so first-use acknowledgement may recur on restart. Sessions are single-account and in memory.

## Preview with test identities

For isolated development only, run from the repository root with a disposable PostgreSQL database named daydream_test on 127.0.0.1. Set TEST_DATABASE_URL to its connection URL. Build with `cargo build --locked --manifest-path platform/Cargo.toml` after `pnpm install --frozen-lockfile`. Run `node platform/verify.mjs platform/target/debug --preview`. If using CARGO_TARGET_DIR, substitute its debug directory. The harness creates a private schema and runs its integration tests before starting the local Vite server. It exposes a synthetic, automatically authenticated test account on this computer. Use only on a private development machine. Press Enter to stop. Delete the disposable database after use. No production identity provider, accounts or secrets should be used.

Visit http://127.0.0.1:5173/?inspect=1 after test login. The inspector selects a control and copies its structural selector, product, layout and geometry. It omits text, field values and URL parameters. Add layout=phone, input=touch or density=touch independently to view alternate conditions. The inspector is removed from production builds. The real local front end and Rust services support both Vite and the packaged web assets.

## Signed library format

To enable the limited data-only builder in an isolated hotel, provision a separate Ed25519 signing seed outside the deployment tree. Supply its protected 32-byte raw file via BUILDER_PRIVATE_FILE and pin its raw public key as unpadded base64url in BUILDER_PUBLIC_KEY. By default no source is fetched. An instance without the public key cannot publish or open these packages. Key rotation and independent build isolation remain pending. Never use release signing keys for dream packages.

A creator registers a public GitHub repository URL, then queues a full lower-case Git revision. A subdirectory can be selected with the path /tree/HEAD/platform/examples/library. HEAD in this notation is replaced by the immutable queued revision. The only resource fetched is dream.json at that revision, up to 32 KiB. No scripts, HTML, dependencies or build hooks are accepted. See platform/examples/library. The worker signs a binding of hotel, local dream UUID, revision, source and canonical package hash. Publication still requires an explicit creator action. Each open and record request checks the signature and effective release status. A traveler grants open access separately from notes. Release compatibility, revocation, optimistic concurrency and snapshot epochs are enforced on the server. The active count reflects contact within 90 seconds. Host tabs and notes currently work inside one hotel window.

## Verification and limits

Run bash platform/ci.sh via Compatibility for the pinned GitHub revision. It tests the packaged executables in a fresh directory and separate test schema, then produces SHA256SUMS. Verify before extracting. Retain the previous directory and matching database snapshot. Stop writes before making a consistent test copy. Never reuse credentials or run restore tests against live data.

Checkpoints apply only to dream records. They do not back up all hotel data. Revisions share two checked copies of each payload within one database. This does not protect against loss of the database. Deletions prevent restoration of older values. Test data only. General executable packages, independent worker isolation, native isolation, all SDK capabilities, instance migration and independent production qualification remain outstanding.
