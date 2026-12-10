# Lab target: nginx with a self-signed certificate, from a chosen Debian release.
# For testing CryptoScan only. Never expose these containers to a network.
ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends nginx openssl \
 && rm -rf /var/lib/apt/lists/*
ARG KEY_ALG=rsa:2048
RUN openssl req -x509 -newkey ${KEY_ALG} -nodes -days 3650 \
      -subj "/CN=cryptoscan-lab" \
      -keyout /etc/ssl/private/lab.key -out /etc/ssl/certs/lab.crt
ARG PROTOCOLS="TLSv1.2 TLSv1.3"
ARG CURVES="auto"
RUN printf '%s\n' \
      'server {' \
      '  listen 443 ssl;' \
      '  ssl_certificate /etc/ssl/certs/lab.crt;' \
      '  ssl_certificate_key /etc/ssl/private/lab.key;' \
      "  ssl_protocols ${PROTOCOLS};" \
      "  ssl_ecdh_curve ${CURVES};" \
      '  location / { return 200 "cryptoscan lab\n"; }' \
      '}' > /etc/nginx/conf.d/lab.conf \
 && rm -f /etc/nginx/sites-enabled/default \
 && nginx -t
EXPOSE 443
CMD ["nginx", "-g", "daemon off;"]
