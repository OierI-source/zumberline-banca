"""
=============================================================================
 portal/ — PORTAL CORPORATIVO DE ZUMBERLINE (punto de entrada con SSO)
-----------------------------------------------------------------------------
 QUÉ HACE
   Página única que pide iniciar sesión en Keycloak (OIDC + PKCE) y muestra
   un botón por aplicación corporativa:
     * App bancaria (Zumberline Finanzas)
     * Gestión de calidad (WordPress QualityHub)
   Si el usuario pertenece a algún grupo con acceso, el botón está activo;
   si no, aparece en gris y no es un enlace.

 IMPORTANTE (seguridad)
   El portal solo ORIENTA al usuario: la autorización real la vuelve a
   comprobar cada aplicación en el servidor ("ocultar un botón no es
   suficiente", especificación funcional del reto). Pulsar un botón inicia
   el SSO en la aplicación destino; como ya hay sesión en Keycloak, no se
   vuelven a pedir credenciales.

 CLIENTE KEYCLOAK
   "zumberline-portal": confidencial, Standard flow, PKCE S256, mapper
   "groups" (Group Membership, sin ruta completa). Es un cliente
   independiente de la banca y de WordPress.
=============================================================================
"""
from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

from flask import Flask, Response, g, redirect, render_template, session, url_for
from flask_wtf.csrf import CSRFError, CSRFProtect

from .auth import AuthError, IdentityProvider, OIDCClient, PortalUser, SessionStore
from .config import PortalSettings, load_portal_settings

logger = logging.getLogger(__name__)

SESSION_KEY = "sid"
csrf = CSRFProtect()


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


APPS: tuple[dict[str, str], ...] = (
    {"key": "banca", "name": "App bancaria",
     "description": "Tarjetas, movimientos y alertas de Zumberline en MKD Fintech."},
    {"key": "calidad", "name": "Gestión de calidad",
     "description": "QualityHub: documentación y procesos de calidad (WordPress)."},
)


def build_tiles(user: PortalUser | None, settings: PortalSettings) -> list[dict[str, Any]]:
    """Un botón por aplicación con su estado:

    * "allowed": usuario con algún grupo que da acceso -> enlace a la app.
    * "denied":  usuario identificado SIN acceso -> gris, no es un enlace.
    * "login":   nadie ha iniciado sesión -> gris, lleva a iniciar sesión.
    """
    targets = {
        "banca": (settings.banca_url, settings.banca_groups),
        "calidad": (settings.calidad_url, settings.calidad_groups),
    }
    tiles = []
    for app_info in APPS:
        url, groups = targets[app_info["key"]]
        if user is None:
            state = "login"
        else:
            state = "allowed" if user.groups & groups else "denied"
        tiles.append({**app_info, "url": url, "state": state, "allowed": state == "allowed"})
    return tiles


def create_portal_app(settings: PortalSettings | None = None, *, idp: IdentityProvider | None = None) -> Flask:
    settings = settings or load_portal_settings()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [%(name)s] %(message)s")

    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=settings.secret_key,
        DEBUG=False,
        TESTING=settings.env == "testing",
        SESSION_COOKIE_NAME="__Host-zl_portal" if settings.is_production else "zl_portal",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=settings.is_production,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=settings.session_absolute_hours),
        PREFERRED_URL_SCHEME="https" if settings.is_production else "http",
        MAX_CONTENT_LENGTH=16 * 1024,
        WTF_CSRF_TIME_LIMIT=3600,
    )
    csrf.init_app(app)

    provider: IdentityProvider = idp or OIDCClient(
        app, issuer=settings.oidc_issuer, client_id=settings.oidc_client_id,
        client_secret=settings.oidc_client_secret,
    )
    store = SessionStore(idle=timedelta(minutes=settings.session_idle_minutes),
                         absolute=timedelta(hours=settings.session_absolute_hours))
    app.extensions["portal_store"] = store

    # CSP: sin JavaScript; los formularios solo pueden ir al propio portal y a
    # Keycloak (el cierre de sesión redirige al end_session_endpoint).
    csp = "; ".join([
        "default-src 'self'",
        "script-src 'none'",
        "style-src 'self'",
        "img-src 'self'",
        "base-uri 'none'",
        "object-src 'none'",
        f"form-action 'self' {_origin(settings.oidc_issuer)}",
        "frame-ancestors 'none'",
    ])

    @app.before_request
    def load_user() -> None:
        g.user = None
        sid = session.get(SESSION_KEY)
        if sid:
            entry = store.get(sid)
            if entry is None:
                session.pop(SESSION_KEY, None)
            else:
                g.user = entry.user

    @app.after_request
    def security_headers(response: Response) -> Response:
        response.headers["Content-Security-Policy"] = csp
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        # same-origin: el navegador envía Referer solo al propio portal, que es lo que
        # Flask-WTF comprueba en HTTPS para dar por buena una petición POST (CSRF).
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cache-Control"] = "no-store"
        if settings.is_production:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.get("/")
    def index() -> Any:
        if g.user is None:
            return redirect(url_for("login"))
        return render_template("portal.html", user=g.user, tiles=build_tiles(g.user, settings))

    @app.get("/login")
    def login() -> Any:
        try:
            return provider.start_login(url_for("callback", _external=True))
        except AuthError:
            return render_template("error.html", title="Keycloak no disponible",
                                   message="No se ha podido contactar con el sistema de identidad. Inténtalo de nuevo en unos minutos."), 503

    @app.get("/callback")
    def callback() -> Any:
        try:
            user, id_token = provider.finish_login()
        except AuthError:
            logger.warning("Portal: respuesta de inicio de sesión rechazada")
            return render_template("error.html", title="Inicio de sesión no válido",
                                   message="La respuesta del sistema de identidad no es válida o ha caducado."), 401
        session.clear()                      # nueva sesión: evita fijación de sesión
        session[SESSION_KEY] = store.create(user, id_token)
        session.permanent = True
        logger.info("Portal: inicio de sesión de %s (grupos=%s)", user.username, sorted(user.groups))
        return redirect(url_for("index"))

    @app.post("/logout")
    def logout() -> Any:
        sid = session.pop(SESSION_KEY, None)
        entry = store.delete(sid) if sid else None
        session.clear()
        if entry:
            logger.info("Portal: cierre de sesión de %s", entry.user.username)
        target = provider.logout_url(entry.id_token if entry else None, url_for("adios", _external=True))
        return redirect(target or url_for("adios"))

    @app.get("/adios")
    def adios() -> Any:
        # Tras cerrar sesión: el portal sigue visible, con los botones en gris.
        # Pulsar cualquiera inicia de nuevo el login en Keycloak.
        if g.user is not None:
            return redirect(url_for("index"))
        return render_template("portal.html", user=None, tiles=build_tiles(None, settings), logged_out=True)

    @app.get("/salud")
    def salud() -> Any:
        return Response("ok", mimetype="text/plain")

    @app.errorhandler(CSRFError)
    def csrf_error(_: Exception) -> Any:
        return render_template("error.html", title="Petición no válida",
                               message="El formulario ha caducado. Vuelve a cargar la página."), 400

    @app.errorhandler(404)
    def not_found(_: Exception) -> Any:
        return render_template("error.html", title="Página no encontrada", message="La dirección no existe."), 404

    @app.errorhandler(405)
    def not_allowed(_: Exception) -> Any:
        return render_template("error.html", title="Operación no permitida", message="Método no permitido."), 405

    @app.errorhandler(500)
    def server_error(_: Exception) -> Any:
        return render_template("error.html", title="Error interno", message="Se ha producido un error. Inténtalo más tarde."), 500

    return app


__all__ = ["create_portal_app", "build_tiles"]
