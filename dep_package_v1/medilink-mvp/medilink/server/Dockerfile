# --- builder ---------------------------------------------------------------
FROM node:22-alpine AS builder
WORKDIR /app

# Install pnpm. Use npm-install (smaller) for the scaffold; switch to pnpm if preferred.
COPY package.json ./
RUN npm install --omit=dev=false --no-audit --no-fund

COPY tsconfig.json ./
COPY src ./src
RUN npx tsc -p tsconfig.json

# --- runtime ---------------------------------------------------------------
FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production

# Install only production deps in a fresh layer
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund \
 && apk add --no-cache tini

COPY --from=builder /app/dist ./dist
COPY migrations ./migrations

# Drop privileges
RUN addgroup -S app && adduser -S app -G app
USER app

EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD wget -qO- http://localhost:8080/health/live || exit 1

ENTRYPOINT ["/sbin/tini","--"]
CMD ["node","dist/server.js"]
