"""
=============================================================================
 zumberline/__init__.py — FÁBRICA DE LA APLICACIÓN (create_app)
-----------------------------------------------------------------------------
 PUNTO DE ENTRADA DE TODO. Aquí se ve, en orden, cómo se monta la app:
   1. Carga y valida la configuración (config.py).
   2. Configura Flask: cookies seguras, límite de tamaño de peticiones...
   3. Activa CSRF y rate limiting (extensions.py).
   4. Crea las piezas: cliente del banco, auditoría, sesiones, proveedores
      de identidad (LDAP / SSO / demo) y servicios -> Container.
   5. Registra los "hooks" de cada petición: X-Request-ID y carga del usuario.
   6. Cabeceras de seguridad, filtros de plantilla, blueprints y errores.

 MAPA DEL CÓDIGO
   config.py ........ configuración validada (variables de entorno)
   extensions.py .... CSRF, rate limit y contenedor de dependencias
   mkd/ ............. cliente del Web Service REST de MKD Fintech
   auth/ ............ LDAP, SSO (Keycloak), sesión, bloqueo de cuentas
   security/ ........ RBAC (roles/permisos) y cabeceras HTTP
   crypto/ .......... AES-256-GCM, RSA-PSS, generador de claves
   audit/ ........... registro de auditoría con cadena HMAC
   services/ ........ reglas de negocio (tarjetas, movimientos, alertas...)
   web/ ............. vistas, formularios y errores
   templates/ static/  interfaz (HTML + CSS + JS sin código en línea)
=============================================================================
"""
from __future__ import annotations

import logging
import re
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from dotenv import load_dotenv
from flask import Flask, Response, g, request
from werkzeug.middleware.proxy_fix import ProxyFix

from .audit.audit_log import AuditLog
from .auth.providers.base import PasswordAuthProvider
from .auth.providers.dev_provider import DevAuthProvider
from .auth.providers.ldap_provider import ConnectionFactory, LDAPAuthProvider, LDAPSettings
from .auth.providers.oidc_provider import OIDCProvider
from .auth.session import load_current_user
from .auth.store import LoginLockout, SessionStore
from .config import AUTH_PROVIDER_DEV, AUTH_PROVIDER_LDAP, AUTH_PROVIDER_OIDC, Settings, load_settings
from .crypto.cipher import FieldCipher
from .crypto.signing import ReportSigner
from .extensions import CONTAINER_KEY, Container, csrf, limiter
from .mkd.client import MKDFintechClient
from .security.headers import register_security_headers
from .security.rbac import Permission
from .services import AlertService, CardService, DashboardService, TransactionService
from .web.presenters import register_template_filters

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MAX_REQUEST_BYTES = 64 * 1024          # ningún formulario necesita más -> mitiga DoS
REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9-]{8,64}$")

# Menú lateral: cada entrada solo se muestra si el usuario tiene el permiso.
NAVIGATION = (
    {"endpoint": "dashboard.index", "label": "Panel", "icon": "home", "permission": Permission.DASHBOARD_VIEW},
    {"endpoint": "cards.index", "label": "Tarjetas", "icon": "card", "permission": Permission.CARDS_VIEW},
    {"endpoint": "transactions.index", "label": "Movimientos", "icon": "list", "permission": Permission.TRANSACTIONS_VIEW},
    {"endpoint": "alerts.index", "label": "Alertas", "icon": "bell", "permission": Permission.ALERTS_VIEW},
    {"endpoint": "audit.index", "label": "Auditoría", "icon": "shield", "permission": Permission.AUDIT_VIEW},
)


def _resolve(path: str) -> Path:
    candidate = Path(path)
    return candidate if candidate.is_absolute() else PROJECT_ROOT / candidate


def _configure_logging(settings: Settings) -> None:
    logging.basicConfig(
        level=logging.INFO if not settings.is_testing else logging.WARNING,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )


def _build_password_providers(settings: Settings, ldap_factory: ConnectionFactory | None) -> tuple[PasswordAuthProvider, ...]:
    providers: list[PasswordAuthProvider] = []
    if AUTH_PROVIDER_LDAP in settings.auth_providers:
        providers.append(LDAPAuthProvider(
            LDAPSettings(
                url=settings.ldap_url,
                bind_dn=settings.ldap_bind_dn,
                bind_password=settings.ldap_bind_password,
                user_base_dn=settings.ldap_user_base_dn,
                group_base_dn=settings.ldap_group_base_dn,
                group_role_map=settings.group_role_map,
                user_attr=settings.ldap_user_attr,
                user_object_class=settings.ldap_user_object_class,
                start_tls=settings.ldap_start_tls,
                ca_cert_file=settings.ldap_ca_cert_file,
            ),
            connection_factory=ldap_factory,
        ))
    if AUTH_PROVIDER_DEV in settings.auth_providers:
        providers.append(DevAuthProvider(settings.dev_users_password))
    return tuple(providers)


def _build_container(app: Flask, settings: Settings, mkd_client: MKDFintechClient | None,
                     ldap_factory: ConnectionFactory | None) -> Container:
    security_db = _resolve("instance/security.db")
    signer = ReportSigner.load_or_create(
        _resolve(settings.report_signing_key_file),
        settings.report_signing_key_password,
        allow_create=not settings.is_production,   # en producción la clave se provisiona aparte
    )
    mkd = mkd_client or MKDFintechClient(
        settings.mkd_base_url,
        settings.mkd_client_id,
        settings.mkd_client_secret,
        timeout_seconds=settings.mkd_timeout_seconds,
    )
    oidc = None
    if AUTH_PROVIDER_OIDC in settings.auth_providers:
        oidc = OIDCProvider(app, issuer=settings.oidc_issuer, client_id=settings.oidc_client_id,
                            client_secret=settings.oidc_client_secret, group_role_map=settings.group_role_map)
    return Container(
        settings=settings,
        mkd=mkd,
        audit=AuditLog(
            _resolve(settings.audit_db_path),
            settings.audit_hmac_key.encode("utf-8"),
            FieldCipher.from_base64(settings.data_encryption_key),
        ),
        sessions=SessionStore(security_db),
        lockout=LoginLockout(security_db, threshold=settings.lockout_threshold, lock_minutes=settings.lockout_minutes),
        signer=signer,
        password_providers=_build_password_providers(settings, ldap_factory),
        oidc=oidc,
        cards=CardService(mkd),
        transactions=TransactionService(mkd, signer),
        alerts=AlertService(mkd),
        dashboard=DashboardService(mkd),
    )


def _register_request_hooks(app: Flask) -> None:
    @app.before_request
    def _assign_request_id() -> None:
        incoming = request.headers.get("X-Request-ID", "")
        g.request_id = incoming if REQUEST_ID_PATTERN.fullmatch(incoming) else uuid.uuid4().hex

    app.before_request(load_current_user)

    @app.after_request
    def _expose_request_id(response: Response) -> Response:
        response.headers["X-Request-ID"] = g.get("request_id", "")
        return response

    @app.context_processor
    def _inject_globals() -> dict[str, Any]:
        user = g.get("user")
        nav = [item for item in NAVIGATION if user is not None and user.can(item["permission"])]
        return {
            "current_user": user,
            "Permission": Permission,
            "nav_items": nav,
            "session_idle_minutes": app.extensions[CONTAINER_KEY].settings.session_idle_minutes,
        }


def _register_blueprints(app: Flask) -> None:
    from .auth.routes import bp as auth_bp
    from .web.alerts import bp as alerts_bp
    from .web.audit import bp as audit_bp
    from .web.cards import bp as cards_bp
    from .web.dashboard import bp as dashboard_bp
    from .web.errors import register_error_handlers
    from .web.transactions import bp as transactions_bp

    for blueprint in (auth_bp, dashboard_bp, cards_bp, transactions_bp, alerts_bp, audit_bp):
        app.register_blueprint(blueprint)
    register_error_handlers(app)


def create_app(settings: Settings | None = None, *, mkd_client: MKDFintechClient | None = None,
               ldap_connection_factory: ConnectionFactory | None = None) -> Flask:
    if settings is None:
        load_dotenv(PROJECT_ROOT / ".env")
        settings = load_settings()
    _configure_logging(settings)

    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=settings.secret_key,
        DEBUG=False,                                   # el depurador web NUNCA se activa
        TESTING=settings.is_testing,
        # Cookies de sesión (teoría Desarrollo seguro p.33)
        SESSION_COOKIE_NAME="__Host-zl_session" if settings.is_production else "zl_session",
        SESSION_COOKIE_HTTPONLY=True,                  # JavaScript no puede leerla (XSS)
        SESSION_COOKIE_SECURE=settings.is_production,  # solo viaja por HTTPS
        SESSION_COOKIE_SAMESITE="Lax",                 # no se envía en peticiones de otros sitios (CSRF)
        PERMANENT_SESSION_LIFETIME=timedelta(hours=settings.session_absolute_hours),
        MAX_CONTENT_LENGTH=MAX_REQUEST_BYTES,
        WTF_CSRF_TIME_LIMIT=3600,
        PREFERRED_URL_SCHEME="https" if settings.is_production else "http",
        RATELIMIT_HEADERS_ENABLED=True,
    )
    if settings.proxy_count:
        # Detrás de nginx: confiar SOLO en el número indicado de proxies
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=settings.proxy_count, x_proto=settings.proxy_count,  # type: ignore[method-assign]
                                x_host=settings.proxy_count)

    csrf.init_app(app)
    limiter.init_app(app)
    app.extensions[CONTAINER_KEY] = _build_container(app, settings, mkd_client, ldap_connection_factory)

    _register_request_hooks(app)
    sso_origins: tuple[str, ...] = ()
    if AUTH_PROVIDER_OIDC in settings.auth_providers and settings.oidc_issuer:
        issuer = urlsplit(settings.oidc_issuer)
        sso_origins = (f"{issuer.scheme}://{issuer.netloc}",)
    register_security_headers(app, enable_hsts=settings.is_production, form_action_origins=sso_origins)
    register_template_filters(app)
    _register_blueprints(app)
    return app
