# syntax=docker/dockerfile:1

# ---------- 1) Compilar el frontend ----------
FROM node:24-alpine AS client-build
WORKDIR /app/client
COPY client/package*.json ./
RUN npm ci
COPY client/ ./
RUN npm run build

# ---------- 2) Dependencias de producción del backend ----------
FROM node:24-alpine AS server-deps
WORKDIR /app/server
COPY server/package*.json ./
RUN npm ci --omit=dev && npm cache clean --force

# ---------- 3) Imagen final ----------
FROM node:24-alpine
ENV NODE_ENV=production \
    PORT=3002 \
    DB_FILE=/data/auth.db \
    NODE_OPTIONS=--disable-warning=ExperimentalWarning

WORKDIR /app/server
COPY --from=server-deps /app/server/node_modules ./node_modules
COPY server/package.json ./
COPY server/src ./src
COPY server/scripts ./scripts
COPY --from=client-build /app/client/dist /app/client/dist

RUN mkdir -p /data && chown node:node /data
VOLUME ["/data"]

USER node
EXPOSE 3002
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3002/api/health || exit 1

CMD ["node", "src/index.js"]
