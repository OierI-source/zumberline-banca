"""
=============================================================================
 zumberline/extensions.py — EXTENSIONES Y CONTENEDOR DE SERVICIOS
-----------------------------------------------------------------------------
 * csrf     -> Flask-WTF: token anti-CSRF en TODOS los formularios POST
               (teoría WS Seguridad p.122 "Protección contra CSRF").
 * limiter  -> Flask-Limiter: limitación de peticiones por IP
               (teoría WS Seguridad p.121 "Rate limiting ... prevenir DoS").
 * Container -> agrupa las instancias únicas (cliente del banco, auditoría,
               servicios...) creadas en create_app(). Inyección de
               dependencias: en los tests se sustituyen por dobles.
=============================================================================
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from flask import current_app
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf import CSRFProtect

if TYPE_CHECKING:  # solo para el tipado, evita importaciones circulares
    from .audit.audit_log import AuditLog
    from .auth.providers.base import PasswordAuthProvider
    from .auth.providers.oidc_provider import OIDCProvider
    from .auth.store import LoginLockout, SessionStore
    from .config import Settings
    from .crypto.signing import ReportSigner
    from .mkd.client import MKDFintechClient
    from .services import AlertService, CardService, DashboardService, TransactionService

CONTAINER_KEY = "zumberline"
DEFAULT_RATE_LIMIT = "300 per minute"

csrf = CSRFProtect()
limiter = Limiter(key_func=get_remote_address, default_limits=[DEFAULT_RATE_LIMIT], storage_uri="memory://")


@dataclass(frozen=True)
class Container:
    settings: "Settings"
    mkd: "MKDFintechClient"
    audit: "AuditLog"
    sessions: "SessionStore"
    lockout: "LoginLockout"
    signer: "ReportSigner"
    password_providers: "tuple[PasswordAuthProvider, ...]"
    oidc: "OIDCProvider | None"
    cards: "CardService"
    transactions: "TransactionService"
    alerts: "AlertService"
    dashboard: "DashboardService"


def get_container() -> Container:
    return current_app.extensions[CONTAINER_KEY]
