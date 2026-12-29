# SPDX-FileCopyrightText: 2024 Nostr Nests
# SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
# SPDX-License-Identifier: MIT AND GPL-3.0-or-later
#
# The access service of the call server: it checks a NIP-98 event and gives a token
# for the MoQ router. Taken from Nests (moq-auth); changed for NodusRetis: the
# dependencies come from package-lock.json, and the service runs without root.
#
# The dependencies are JavaScript only: they are installed and built on the platform of
# the build, and the image of the target only receives files (no RUN, so no emulator).
FROM --platform=$BUILDPLATFORM docker.io/library/node:22-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src/ src/
RUN npm run build && rm -rf node_modules && npm ci --omit=dev --ignore-scripts

FROM docker.io/library/node:22-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e
WORKDIR /app
ENV NODE_ENV=production
COPY package.json ./
COPY --from=builder /app/node_modules node_modules/
COPY --from=builder /app/dist dist/
# The account "node" of the image: the service keeps nothing on disk.
USER node
EXPOSE 8080
CMD ["node", "dist/index.js"]
