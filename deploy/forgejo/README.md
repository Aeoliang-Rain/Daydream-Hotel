# Signed publishing

## Provision the private services

Use the pinned linux/amd64 images. Keep Forgejo, the database, the signer and
the Git bridge on private networks. Expose Git and web traffic through TLS.
Never route the internal draft or pre-receive endpoints through the public
web proxy. Give the executor a separate HTTPS origin terminating at the API.
Preserve its Authorization and X-Catalog-Service headers.

Create a dedicated PostgreSQL database for Forgejo with TLS enabled. Set
FORGE_DB_HOST, FORGE_DB_NAME, FORGE_DB_USER, and data/secrets/forge_database.
Set INSTANCE_ID, INSTANCE_TIMEZONE, GIT_ORIGIN and SIGNING_KID. Supply a PEM
Ed25519 private key in data/secrets/signing_key and a separate random bearer
secret in data/secrets/signing_token. Restrict these files to the service
accounts. For a shared single-origin deployment keep GIT_ORIGIN as the public
shared origin and set GIT_INTERNAL_ORIGIN to the trusted internal Git backend
used by server-to-server API, dispatcher and build requests (Compose uses
http://forgejo:3000). Start the forge profile and provision read,
provisioning and package publisher accounts. Reserve the private
daydream-packages organization for the publisher. Set up the instance
identity provider before enabling sign-in.

Run the Git bridge from apps/api/dist/modules/forgejo/bridge.js as a dedicated
user with Git, jq and curl, access to the repository volume, and access to the
Forgejo database. Set FORGE_REPOSITORY_ROOT, FORGE_DATABASE_URL, INSTANCE_ID,
FORGE_BRIDGE_HOST, FORGE_BRIDGE_TOKEN_FILE, FORGE_PRE_RECEIVE (the absolute
path to the executable pre-receive script), FORGE_CHECK_URL (private API
/internal/pre-receive) and FORGE_HEADERS_FILE (a curl header file containing
X-Catalog-Service). Keep the header file outside the repositories.

Create data/forge-control/settings.json following the strict schema in
apps/api/src/modules/forgejo/environment.ts. The config object contains
instanceId, gitOrigin, readToken, adminToken, publisherToken, publisherId
(decimal string), builderDigest (the locked Node manifest digest) and
workflowDigest (SHA-256 of the unchanged release.yml). At the top level set
signerOrigin (http://signer:9092), signerToken, bridgeOrigin, bridgeToken,
inboundToken and pin. Use independent high-entropy credentials of at least
32 characters. The pin contains kid, publicKeyBase64 (32 raw Ed25519 bytes)
and sha256Fingerprint (lowercase hex of those bytes). Set FORGE_ENABLED=true
only after provisioning. Configure VITE_CATALOG_TRUST with the public
instanceId, roots and endorsements and VITE_INSTANCE_CAPABILITIES with a
JSON array of allowed capabilities before building the client.

Optional sources use distinct stable IDs, HTTPS origins, trust pins and an
optional repository path. Explicitly allow each redirect origin and list
exact private IPs per origin under privateAddresses. Synchronization stores
evidence. Review the upstream identity, version, permissions and local name
before approving an import.

## Start the isolated pools

Apply dispatch.sql to the Forgejo database before registering a release
runner. Use a dedicated dispatcher login with access to install the trigger
and update the scheduling tables. Set FORGE_DATABASE_URL for the dispatcher.
Give data/dispatcher/settings.json only gitOrigin and readToken. The dispatcher
verifies the template at the immutable commit, the protected tag and the
single producer job. Its database trigger must remain installed throughout
Forgejo upgrades. Drain the release pool before changing the schema.

Register separate runners using the pinned runner binary and distinct
registration tokens. Keep their .runner files in data/runner and
data/runner-pr. Assign only daydream-release:host and daydream-pr:host
respectively. Use the forge-runner and forge-pr profiles. Restrict the PR
network to the public Git endpoint. Use disposable PR registrations on an
isolated host. Never mount a container socket, signing material, the request
queue or release credentials in the PR pool. Match the release runner's
mapped UID to the executor account on data/requests with mode 0700. Check
that /opt/daydream/submit is executable.

## Run the outer executor

Install the corresponding source under ~/daydream-builder on a dedicated
Linux build account with Node 24, Git, the pinned pnpm version, rootless
Podman and delegated cgroup v2 CPU, memory and PID controllers. Install with
pnpm install --frozen-lockfile and run pnpm build. Provision
@bytecodealliance/jco 1.43.0 in the build environment for component input.
Preload the locked Node manifest and blobs in this account's Podman store.
The inner build validates image identity and actual cgroup limits, runs
offline as UID 65534 and receives only a read-only source tree.

Install executor.service as a user unit. In ~/.config/daydream/executor.env
set REQUEST_DIRECTORY to the absolute host path of data/requests, GIT_ORIGIN,
INGEST_ORIGIN and INGEST_SERVICE_TOKEN (the API inboundToken). In a
single-origin deployment also set GIT_INTERNAL_ORIGIN to the trusted internal
Git backend for source fetches and Actions token requests while keeping the
public GIT_ORIGIN and issuer unchanged. Restrict the file to its owner. Start
the service before allowing release jobs. Commit release.yml byte-for-byte as
.forgejo/workflows/release.yml and restrict v* tags to approved maintainers.

For an offline build set RELEASE_IMAGE_DIR to a verified cache containing
node-dir, postgres-dir, forgejo-dir and runner-dir. Preserve manifest.json,
the locked index.json where applicable, and each config and compressed
layer under its digest without the algorithm prefix. Run pnpm build:release
twice and compare SHA256SUMS.txt. Run python3 scripts/test-images.py with
the same cache.
