# Keys Cloud API. In Coolify: Build Pack "Dockerfile", base directory cloud/api, port 3480.
# Secrets (DATABASE_URL, SECRETS_KEY) are pasted in Coolify, never here.
FROM node:24-alpine AS build
WORKDIR /app
RUN npm install -g pnpm@12.21.0
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN pnpm build && pnpm prune --prod

FROM node:24-alpine
ENV NODE_ENV=production PORT=3480
WORKDIR /app
COPY --from=build /app/package.json ./
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
USER node
EXPOSE 3480
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:3480/health >/dev/null || exit 1
CMD ["node", "dist/main.js"]
