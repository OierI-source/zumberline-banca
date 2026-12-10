#!/usr/bin/env bash
# =============================================================================
#  deploy/debian/generar_pki.sh — CA DEL LABORATORIO + CERTIFICADOS DE LAS 2 VMs
#
#  Ejecutar UNA vez (p. ej. en la .74, como root). Genera fuera del repo:
#     ca.crt / ca.key      CA propia (ca.key no sale de esa máquina)
#     vm73.crt / vm73.key  10.11.0.73: banca, portal y calidad .zumberline.local
#     vm74.crt / vm74.key  10.11.0.74: sso.zumberline.local, ldap.zumberline.local
#
#  Uso:  bash generar_pki.sh [directorio]     (por defecto /root/pki-zumberline)
#  Si la CA ya existe, se reutiliza (solo se regeneran los certificados).
# =============================================================================
set -euo pipefail
DIR=${1:-/root/pki-zumberline}
DIAS=365
mkdir -p "$DIR"; cd "$DIR"; umask 077

if [ ! -f ca.key ]; then
  openssl genrsa -out ca.key 4096
  openssl req -x509 -new -key ca.key -sha256 -days 1095 -out ca.crt -subj "/O=Zumberline/CN=Zumberline Lab CA"
fi

emitir() {  # emitir <nombre> <CN> <SAN>
  openssl genrsa -out "$1.key" 3072
  openssl req -new -key "$1.key" -out "$1.csr" -subj "/O=Zumberline/CN=$2"
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n' "$3" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out "$1.crt" -days "$DIAS" -sha256 -extfile "$1.ext"
  rm -f "$1.csr" "$1.ext"
}

emitir vm73 banca.zumberline.local "DNS:banca.zumberline.local,DNS:portal.zumberline.local,DNS:calidad.zumberline.local,IP:10.11.0.73"
emitir vm74 sso.zumberline.local      "DNS:sso.zumberline.local,DNS:ldap.zumberline.local,IP:10.11.0.74"

chmod 644 ca.crt vm73.crt vm74.crt
echo "Generados en $DIR:"; ls -l "$DIR"
echo "Copia a la .73 SOLO: ca.crt vm73.crt vm73.key  (nunca ca.key)"
