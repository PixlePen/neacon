# Neacon Fernwartung – MeshCentral (Apache 2.0, https://meshcentral.com) als eigener Container
# Erreichbar nur über Caddy unter <NEACON_PUBLIC_URL>/mesh/ ; Neacon steuert es über den internen Steuerkanal.
FROM node:22-bookworm-slim
ARG MESHCENTRAL_VERSION=1.2.5
ENV NODE_ENV=production
WORKDIR /opt/meshcentral
# 0.9.5 (Sicherheitsprüfung): qs über „overrides“ auf die korrigierte Fassung heben (GHSA-x5fp-wj9c-mxmx, GHSA-4mjr-xmp4-gh2g).
# compression und node-forge pinnt MeshCentral exakt (Prüfung beim Start) – die werden mit dem nächsten MeshCentral-Update aktualisiert.
RUN printf '{"name":"neacon-meshcentral","version":"1.0.0","private":true,"dependencies":{"meshcentral":"%s"},"overrides":{"qs":"^6.16.0"}}\n' \
        "${MESHCENTRAL_VERSION}" > package.json \
 && npm install --omit=dev --no-audit --no-fund \
 && npm cache clean --force \
 && mkdir -p meshcentral-data meshcentral-files meshcentral-backups \
 && chown -R node:node /opt/meshcentral
COPY --chmod=0755 entrypoint.sh /usr/local/bin/neacon-mesh-entrypoint
COPY --chmod=0644 mkconfig.js /usr/local/lib/neacon-mesh-mkconfig.js
USER node
EXPOSE 4430
VOLUME ["/opt/meshcentral/meshcentral-data", "/opt/meshcentral/meshcentral-files"]
ENTRYPOINT ["/usr/local/bin/neacon-mesh-entrypoint"]
