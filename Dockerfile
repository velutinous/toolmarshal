# ToolMarshal container image.
#   docker build -t toolmarshal .
#   docker run --rm -p 127.0.0.1:7410:7410 -v "$PWD/config:/config" -v toolmarshal-data:/data \
#     toolmarshal serve -c /config/toolmarshal.config.json
FROM node:22-bookworm-slim

ENV NODE_ENV=production \
    npm_config_update_notifier=false \
    npm_config_fund=false \
    npm_config_cache=/tmp/.npm

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY src ./src
COPY ui ./ui
COPY demo ./demo
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.md README.md ./

RUN mkdir -p /data /config && chown node:node /data /config
USER node
VOLUME ["/data"]
EXPOSE 7410

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s \
  CMD node -e "fetch('http://127.0.0.1:7410/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["node", "/app/src/cli.js"]
CMD ["serve", "-c", "/config/toolmarshal.config.json"]
