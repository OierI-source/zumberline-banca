"""
=============================================================================
 zumberline/security/headers.py — CABECERAS HTTP DE SEGURIDAD
-----------------------------------------------------------------------------
 QUÉ HACE
   Añade a TODAS las respuestas las cabeceras de bastionado del navegador.

 TEORÍA
   * Desarrollo seguro p.33 "Implementar X-Frame-Options" (clickjacking) y
     "Cookies con HTTPOnly y Secure flag" (las cookies se configuran en
     zumberline/__init__.py).
   * Desarrollo seguro p.32 "Ocultar la versión" -> quitamos la cabecera
     Server y no enviamos X-Powered-By.
   * WS Seguridad p.127 "HSTS: forzar a los clientes a conectarse siempre
     mediante HTTPS".

 CABECERAS
   Content-Security-Policy ... solo se cargan recursos de NUESTRO dominio;
                               sin JavaScript en línea -> mitiga XSS.
   X-Frame-Options / frame-ancestors ... nadie puede meter la app en un iframe.
   X-Content-Type-Options ... el navegador no "adivina" tipos (MIME sniffing).
   Referrer-Policy ... no se filtran URLs internas a otros sitios.
   Permissions-Policy ... desactiva cámara, micrófono, geolocalización...
   Cross-Origin-*-Policy ... aislamiento frente a otras pestañas/orígenes.
   Strict-Transport-Security ... solo en producción (requiere HTTPS real).
   Cache-Control: no-store ... los datos bancarios no quedan en la caché
                               del navegador ni de proxies.

 RA: PPS RA6 (configurar servidores web de forma segura)
=============================================================================
"""
from __future__ import annotations

from flask import Flask, Response, request

CONTENT_SECURITY_POLICY = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])

PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
HSTS_VALUE = "max-age=31536000; includeSubDomains"


def register_security_headers(app: Flask, *, enable_hsts: bool) -> None:
    @app.after_request
    def _apply_headers(response: Response) -> Response:
        headers = response.headers
        headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
        headers["X-Frame-Options"] = "DENY"
        headers["X-Content-Type-Options"] = "nosniff"
        headers["Referrer-Policy"] = "same-origin"
        headers["Permissions-Policy"] = PERMISSIONS_POLICY
        headers["Cross-Origin-Opener-Policy"] = "same-origin"
        headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if enable_hsts:
            headers["Strict-Transport-Security"] = HSTS_VALUE
        # Los ficheros estáticos (CSS, logo) sí pueden cachearse; el resto NO.
        if not request.path.startswith("/static/"):
            headers["Cache-Control"] = "no-store"
            headers["Pragma"] = "no-cache"
        headers.pop("Server", None)
        headers.pop("X-Powered-By", None)
        return response
