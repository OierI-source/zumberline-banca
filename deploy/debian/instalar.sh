#!/usr/bin/env bash
# =============================================================================
#  deploy/debian/instalar.sh — PRIMERA INSTALACIÓN en la VM 10.11.0.73 (Debian 12)
#
#  Requisito previo (como root):
#     apt install -y git
#     git clone <URL-del-repo> /opt/zumberline/app
#     bash /opt/zumberline/app/deploy/debian/instalar.sh
#
#  Es idempotente: se puede volver a ejecutar sin romper nada (no machaca el
#  .env de producción ni las claves ya generadas).
#
#  Estructura que deja montada:
#     /opt/zumberline/app      código (clon de git, propiedad de root)
#     /opt/zumberline/venv     entorno Python 3.12
#     /opt/zumberline/python   Python 3.12 gestionado por uv (Debian 12 trae 3.11)
#     /etc/zumberline/         configuración y secretos (zumberline.env)
#     /var/lib/zumberline/     datos: audit.db, security.db, clave de firma
# =============================================================================
set -euo pipefail
umask 022

BASE=/opt/zumberline
APP_DIR=$BASE/app
VENV=$BASE/venv
ETC=/etc/zumberline
DATA=/var/lib/zumberline
ENV_FILE=$ETC/zumberline.env
SRC=$APP_DIR/deploy/debian
export UV_PYTHON_INSTALL_DIR=$BASE/python
export PATH=/usr/local/bin:$PATH

paso() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
aviso() { printf '\033[1;33m[!] %s\033[0m\n' "$*"; }

[ "$(id -u)" -eq 0 ] || { echo "Ejecuta este script como root."; exit 1; }
[ -d "$APP_DIR/.git" ] || { echo "No encuentro el repositorio en $APP_DIR (haz antes el git clone)."; exit 1; }

paso "Paquetes del sistema"
apt-get update -qq
apt-get install -y -qq git curl ca-certificates apache2 >/dev/null
a2enmod -q ssl proxy proxy_http headers >/dev/null

paso "Usuario de servicio 'zumberline' (sin shell ni login)"
id zumberline >/dev/null 2>&1 || useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin zumberline

paso "Directorios de datos y configuración"
install -d -o zumberline -g zumberline -m 700 "$DATA"
install -d -o root -g zumberline -m 750 "$ETC"
# La app guarda security.db en <app>/instance -> lo redirigimos a /var/lib/zumberline
if [ ! -e "$APP_DIR/instance" ]; then ln -s "$DATA" "$APP_DIR/instance"; fi

paso "uv + Python 3.12"
if ! command -v uv >/dev/null 2>&1; then
  curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh
fi
uv python install 3.12
[ -x "$VENV/bin/python" ] || uv venv --python 3.12 --python-preference only-managed "$VENV"

paso "Dependencias de la app (requirements.txt)"
uv pip install -q --python "$VENV/bin/python" -r "$APP_DIR/requirements.txt"

paso "Fichero de configuración $ENV_FILE"
if [ ! -f "$ENV_FILE" ]; then
  install -o root -g zumberline -m 640 "$SRC/zumberline.env.example" "$ENV_FILE"
  echo "Creado a partir de la plantilla."
fi
# Genera los secretos internos que estén vacíos (nunca se sobreescriben)
cd "$APP_DIR"
"$VENV/bin/python" -c "from zumberline.crypto.keys import generate_env_secrets as g; [print(f'{k}={v}') for k, v in g().items()]" |
while read -r linea; do
  # Se separa por el PRIMER '=' (los valores base64 terminan en '=' y no deben perderse)
  clave=${linea%%=*}; valor=${linea#*=}
  if grep -q "^${clave}=$" "$ENV_FILE"; then
    sed -i "s|^${clave}=$|${clave}=${valor}|" "$ENV_FILE"
    echo "  $clave generado"
  fi
done
chown root:zumberline "$ENV_FILE"; chmod 640 "$ENV_FILE"

paso "Clave RSA de firma de informes"
if [ ! -f "$DATA/report_signing_key.pem" ]; then
  runuser -u zumberline -- "$VENV/bin/python" -m zumberline.crypto.keys --rsa "$DATA/report_signing_key.pem"
else
  echo "Ya existe, no se toca."
fi

paso "Servicio systemd y comando de despliegue"
install -m 644 "$SRC/zumberline.service" /etc/systemd/system/zumberline.service
# Envoltorio: ejecuta una COPIA de deploy.sh, porque git sobrescribe el original
# mientras se está ejecutando la actualización.
cat > /usr/local/sbin/zumberline-deploy <<'WRAP'
#!/usr/bin/env bash
tmp=$(mktemp /tmp/zumberline-deploy.XXXXXX)
cp /opt/zumberline/app/deploy/debian/deploy.sh "$tmp"
trap 'rm -f "$tmp"' EXIT
bash "$tmp" "$@"
WRAP
chmod 755 /usr/local/sbin/zumberline-deploy
systemctl daemon-reload
systemctl enable -q zumberline

paso "Sitio de Apache (banca.zumberline.local)"
install -m 644 "$SRC/apache-banca.conf" /etc/apache2/sites-available/zumberline-banca.conf
# Nombre antiguo del sitio (finanzas) -> se retira si existe
if [ -e /etc/apache2/sites-available/zumberline-finanzas.conf ]; then
  a2dissite -q zumberline-finanzas >/dev/null 2>&1 || true
  rm -f /etc/apache2/sites-available/zumberline-finanzas.conf
fi
if [ -f /etc/ssl/zumberline/vm73.crt ] && [ -f /etc/ssl/zumberline/vm73.key ]; then
  a2ensite -q zumberline-banca >/dev/null
  apache2ctl configtest && systemctl reload apache2
else
  aviso "Faltan /etc/ssl/zumberline/vm73.crt y vm73.key: el sitio NO se activa todavía."
  aviso "Cópialos (ver docs/DESPLIEGUE.md, paso Certificados) y ejecuta: a2ensite zumberline-banca && systemctl reload apache2"
fi

paso "Arranque"
faltan=""
for v in MKD_CLIENT_ID MKD_CLIENT_SECRET OIDC_CLIENT_SECRET; do
  grep -q "^${v}=$" "$ENV_FILE" && faltan="$faltan $v"
done
if [ -n "$faltan" ]; then
  aviso "Falta rellenar en $ENV_FILE:$faltan"
  aviso "Cuando lo tengas:  nano $ENV_FILE  &&  systemctl restart zumberline"
else
  systemctl restart zumberline
  sleep 3
  systemctl --no-pager --lines=5 status zumberline || true
fi

paso "Portal corporativo (portal.zumberline.local)"
PORTAL_ENV=$ETC/portal.env
if [ ! -f "$PORTAL_ENV" ]; then
  install -o root -g zumberline -m 640 "$SRC/portal.env.example" "$PORTAL_ENV"
  echo "Creado $PORTAL_ENV a partir de la plantilla."
fi
if grep -q "^PORTAL_SECRET_KEY=$" "$PORTAL_ENV"; then
  clave=$("$VENV/bin/python" -c "import secrets; print(secrets.token_urlsafe(48))")
  sed -i "s|^PORTAL_SECRET_KEY=$|PORTAL_SECRET_KEY=${clave}|" "$PORTAL_ENV"
  echo "  PORTAL_SECRET_KEY generado"
fi
chown root:zumberline "$PORTAL_ENV"; chmod 640 "$PORTAL_ENV"
install -m 644 "$SRC/portal.service" /etc/systemd/system/zumberline-portal.service
install -m 644 "$SRC/apache-portal.conf" /etc/apache2/sites-available/zumberline-portal.conf
systemctl daemon-reload
if openssl x509 -in /etc/ssl/zumberline/vm73.crt -noout -ext subjectAltName 2>/dev/null | grep -q portal.zumberline.local; then
  a2ensite -q zumberline-portal >/dev/null
  apache2ctl configtest && systemctl reload apache2
else
  aviso "El certificado vm73 no incluye portal.zumberline.local: regénéralo (generar_pki.sh) y vuelve a ejecutar instalar.sh."
fi
if grep -q "^OIDC_CLIENT_SECRET=$" "$PORTAL_ENV"; then
  aviso "Falta OIDC_CLIENT_SECRET (cliente zumberline-portal) en $PORTAL_ENV"
  aviso "Cuando lo tengas:  nano $PORTAL_ENV  &&  systemctl restart zumberline-portal"
else
  systemctl enable -q zumberline-portal     # solo se activa cuando ya está configurado
  systemctl restart zumberline-portal
  sleep 2
  systemctl --no-pager --lines=3 status zumberline-portal || true
fi

paso "Hecho. Para actualizar en el futuro:  zumberline-deploy"
