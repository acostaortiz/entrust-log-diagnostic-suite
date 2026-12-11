#!/usr/bin/env bash
# ==============================================================================
# IT SERVICIOS DE VENEZUELA, S.A. — Entrust Log Diagnostic Suite v3.19.0
# Configurador Reverse Proxy HTTPS (Nginx + TLS 1.2/1.3 + Headers ISO 27001)
# Servidor destino: Ubuntu 22.04 LTS | Backend local: 127.0.0.1:8085
# ==============================================================================
set -euo pipefail

DOMAIN="${1:-10.16.13.86}"
BACKEND_PORT="${2:-8085}"
SSL_DIR="/etc/ssl/entrust-suite"
NGINX_SITE="/etc/nginx/sites-available/entrust-log-suite"
NGINX_ENABLED="/etc/nginx/sites-enabled/entrust-log-suite"
DAYS_VALID="${DAYS_VALID:-825}"

echo "[1/6] Verificando dependencias (nginx, openssl)..."
if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: Ejecute este script como root o mediante sudo." >&2
  exit 1
fi

apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx openssl

echo "[2/6] Generando certificado TLS X.509 (TLS 1.2/1.3, RSA 4096) para ${DOMAIN}..."
mkdir -p "${SSL_DIR}"
chmod 700 "${SSL_DIR}"

SAN_EXT="subjectAltName=DNS:${DOMAIN},DNS:localhost,IP:127.0.0.1"
if [[ "${DOMAIN}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  SAN_EXT="subjectAltName=IP:${DOMAIN},IP:127.0.0.1,DNS:localhost"
fi

if [ ! -f "${SSL_DIR}/suite.crt" ] || [ ! -f "${SSL_DIR}/suite.key" ]; then
  openssl req -x509 -nodes -newkey rsa:4096 -days "${DAYS_VALID}" \
    -keyout "${SSL_DIR}/suite.key" \
    -out "${SSL_DIR}/suite.crt" \
    -subj "/C=VE/ST=Distrito Capital/L=Caracas/O=IT Servicios de Venezuela S.A./OU=Seguridad Entrust/CN=${DOMAIN}" \
    -addext "${SAN_EXT}"
  chmod 600 "${SSL_DIR}/suite.key"
  chmod 644 "${SSL_DIR}/suite.crt"
else
  echo "  -> Certificado existente conservado en ${SSL_DIR}/suite.crt"
fi

echo "[3/6] Escribiendo configuración Nginx (${NGINX_SITE})..."
cat > "${NGINX_SITE}" <<EOF
server {
    listen 80;
    server_name ${DOMAIN};
    return 301 https://\$host\$request_uri;
}

server {
    listen 443 ssl http2;
    server_name ${DOMAIN};

    ssl_certificate     ${SSL_DIR}/suite.crt;
    ssl_certificate_key ${SSL_DIR}/suite.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;
    ssl_ciphers         ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
    ssl_session_cache   shared:SSL:10m;
    ssl_session_timeout 10m;

    # Hardening Headers ISO 27001 / SUDEBAN
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header X-XSS-Protection "1; mode=block" always;

    # Soporte para subidas masivas por chunks y manuales PDF (hasta 120M por chunk/archivo)
    client_max_body_size 120M;
    proxy_read_timeout 600s;
    proxy_connect_timeout 60s;
    proxy_send_timeout 600s;
    proxy_request_buffering off;

    location / {
        proxy_pass http://127.0.0.1:${BACKEND_PORT};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Connection "";
    }
}
EOF

echo "[4/6] Habilitando sitio Nginx y validando sintaxis..."
ln -sf "${NGINX_SITE}" "${NGINX_ENABLED}"
rm -f /etc/nginx/sites-enabled/default || true
nginx -t

echo "[5/6] Recargando Nginx y abriendo puertos UFW si está activo..."
systemctl enable nginx >/dev/null 2>&1 || true
systemctl restart nginx
if command -v ufw >/dev/null 2>&1 && ufw status | grep -qi "Status: active"; then
  ufw allow 'Nginx Full' >/dev/null 2>&1 || true
  ufw allow 443/tcp >/dev/null 2>&1 || true
fi

echo "[6/6] Completado. Suite Entrust accesible vía HTTPS en https://${DOMAIN}/"
echo "Nota: Para activar Login/RBAC en producción, configure ENTRUST_AUTH_ENABLED=1 en /etc/systemd/system/logdiagnostix.service o desde el panel Seguridad & RBAC de la interfaz."
