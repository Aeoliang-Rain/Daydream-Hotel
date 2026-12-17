FROM node:24-bookworm-slim@sha256:65b4e651c713ffbc5b2d28fad41a99e6c23ef4c94a2a085f712b1bae7a5f8bb9 AS deps
WORKDIR /opt/daydream-builder
RUN corepack enable
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml ./
COPY packages/contracts/package.json packages/contracts/
COPY packages/sdk/package.json packages/sdk/
COPY packages/ui/package.json packages/ui/
COPY apps/web/package.json apps/web/
RUN pnpm install --frozen-lockfile --ignore-scripts --config.package-import-method=copy \
    && rm -f node_modules/.modules.yaml node_modules/.pnpm-workspace-state-v1.json \
    && rm pnpm-workspace.yaml pnpm-lock.yaml
COPY packages/contracts/dist packages/contracts/dist
COPY packages/sdk/dist packages/sdk/dist
COPY packages/ui/dist packages/ui/dist
COPY packages/ui/src/theme.css packages/ui/src/icons.tsx packages/ui/src/overlays.tsx packages/ui/src/primitives.tsx packages/ui/src/
COPY scripts/box-policy.mjs scripts/check-guards.mjs scripts/plugin-build.mjs scripts/
COPY deploy/forgejo/compile-miniapp.mjs deploy/forgejo/materialize-deps.mjs deploy/forgejo/wasi-compile.mjs deploy/forgejo/release.yml deploy/forgejo/
COPY deploy/images.lock.json deploy/

FROM node:24-bookworm-slim@sha256:65b4e651c713ffbc5b2d28fad41a99e6c23ef4c94a2a085f712b1bae7a5f8bb9
COPY --from=deps /opt/daydream-builder /opt/daydream-builder
WORKDIR /src
ENV NODE_ENV=production DAYDREAM_BUILDER_ROOT=/opt/daydream-builder
USER 65534:65534
ENTRYPOINT ["node", "/opt/daydream-builder/deploy/forgejo/compile-miniapp.mjs"]
CMD []
