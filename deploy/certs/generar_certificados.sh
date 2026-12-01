#!/usr/bin/env bash
# =============================================================================
#  deploy/certs/generar_certificados.sh — PKI DEL LABORATORIO
#  Crea una CA propia y un certificado para finanzas/sso/ldap firmado por ella
#  (teoría: "Certificados digitales emitidos por una CA" - Autenticación p.67).
#  Uso:  bash deploy/certs/generar_certificados.sh
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"

umask 077                               # claves privadas solo legibles por el propietario

openssl genrsa -out ca.key 4096
openssl req -x509 -new -key ca.key -sha256 -days 365 -out ca.crt \
  -subj "/O=Zumberline/CN=Zumberline Lab CA"

openssl genrsa -out zumberline.key 3072
openssl req -new -key zumberline.key -out zumberline.csr -subj "/O=Zumberline/CN=finanzas.zumberline.local"
cat > san.ext <<EOF
subjectAltName=DNS:finanzas.zumberline.local,DNS:sso.zumberline.local,DNS:openldap
extendedKeyUsage=serverAuth
EOF
openssl x509 -req -in zumberline.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out zumberline.crt -days 365 -sha256 -extfile san.ext
rm -f zumberline.csr san.ext

# Bundle de confianza para la app: CAs públicas + CA del laboratorio
python3 -c "import certifi; print(open(certifi.where()).read())" > bundle.pem
cat ca.crt >> bundle.pem

chmod 644 ca.crt zumberline.crt bundle.pem
echo "Certificados generados en $(pwd). NO subas *.key a git."
