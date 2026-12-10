#!/usr/bin/env bash
# =============================================================================
#  deploy/debian/deploy.sh — ACTUALIZAR la app en el servidor (comando único)
#
#  Instalado como /usr/local/sbin/zumberline-deploy por instalar.sh.
#
#     zumberline-deploy            -> última versión de la rama main
#     zumberline-deploy v1.0       -> una versión etiquetada (tag) o commit
#
#  Qué hace: git fetch -> cambia a la versión -> instala dependencias ->
#  reinicia el servicio -> comprueba /salud. Si la app no arranca, VUELVE
#  SOLA a la versión anterior. Nunca toca /etc/zumberline ni /var/lib/zumberline.
#
#  El servidor NO es sitio para editar código: los cambios se hacen en local,
#  se suben a git y se despliegan con este comando.
# =============================================================================
set -euo pipefail

APP_DIR=/opt/zumberline/app
VENV=/opt/zumberline/venv
BRANCH=${ZL_BRANCH:-main}
LOG=/var/log/zumberline-deploy.log
export UV_PYTHON_INSTALL_DIR=/opt/zumberline/python
export PATH=/usr/local/bin:$PATH

[ "$(id -u)" -eq 0 ] || { echo "Ejecuta como root."; exit 1; }
cd "$APP_DIR"

# Servicios que se actualizan juntos (comparten código y entorno Python).
# El portal solo se reinicia/comprueba si está activado.
SERVICIOS="zumberline"
systemctl is-enabled -q zumberline-portal 2>/dev/null && SERVICIOS="$SERVICIOS zumberline-portal"

aplicar() {
  git checkout -q -f --detach "$1"
  uv pip install -q --python "$VENV/bin/python" -r requirements.txt
  systemctl restart $SERVICIOS
}

responde() {  # responde <puerto>
  for _ in $(seq 1 20); do
    curl -fsS -o /dev/null "http://127.0.0.1:$1/salud" 2>/dev/null && return 0
    sleep 1
  done
  return 1
}

sano() {
  responde 8000 || return 1
  case " $SERVICIOS " in *" zumberline-portal "*) responde 8010 || return 1 ;; esac
  return 0
}

ANTERIOR=$(git rev-parse HEAD)
git fetch -q --prune --tags origin
OBJETIVO=${1:-origin/$BRANCH}
NUEVA=$(git rev-parse --verify -q "${OBJETIVO}^{commit}") || { echo "No existe la versión '$OBJETIVO'."; exit 1; }

echo "Versión actual: $(git log -1 --format='%h %s' "$ANTERIOR")"
echo "Desplegando:    $(git log -1 --format='%h %s' "$NUEVA")"
aplicar "$NUEVA"

if sano; then
  echo "OK: responden en /salud: $SERVICIOS"
  echo "$(date -Is) OK $ANTERIOR -> $NUEVA ($OBJETIVO)" >> "$LOG"
else
  echo "ERROR: la app no arranca. Volviendo a $(git rev-parse --short "$ANTERIOR")..."
  for sv in $SERVICIOS; do journalctl -u "$sv" -n 15 --no-pager || true; done
  aplicar "$ANTERIOR"
  sano && echo "Restaurada la versión anterior." || echo "La versión anterior tampoco responde: revisa journalctl -u zumberline"
  echo "$(date -Is) FALLO $ANTERIOR -> $NUEVA ($OBJETIVO), restaurado" >> "$LOG"
  exit 1
fi
