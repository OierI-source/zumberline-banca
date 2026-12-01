# =============================================================================
#  Dockerfile — IMAGEN DE PRODUCCIÓN DE ZUMBERLINE FINANZAS
#  Bastionado del contenedor (teoría: despliegue seguro, RA8):
#   * Imagen base mínima (slim) con versión fijada.
#   * Dependencias con versión fijada (requirements.txt) y sin caché de pip.
#   * Se ejecuta como usuario SIN privilegios (no root).
#   * Solo se copia el código necesario (ver .dockerignore): ni .env, ni tests,
#     ni claves.
#   * HEALTHCHECK para que el orquestador detecte caídas.
# =============================================================================
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    APP_ENV=production

WORKDIR /app

RUN groupadd --system zumberline && useradd --system --gid zumberline --home /app --shell /usr/sbin/nologin zumberline

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY zumberline/ ./zumberline/
COPY wsgi.py .

RUN mkdir -p /app/instance && chown -R zumberline:zumberline /app/instance && chmod 700 /app/instance

USER zumberline

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/salud', timeout=3).status == 200 else 1)"

# waitress: servidor WSGI de producción. --ident= oculta la cabecera Server.
CMD ["waitress-serve", "--host=0.0.0.0", "--port=8000", "--ident=", "--threads=8", "wsgi:app"]
