"""
=============================================================================
 zumberline/auth/session.py — SESIÓN Y DECORADORES DE AUTORIZACIÓN
-----------------------------------------------------------------------------
 QUÉ HACE
   * load_current_user(): se ejecuta ANTES de cada petición. Lee la cookie,
     comprueba en el servidor que la sesión sigue viva (SessionStore) y
     deja el usuario en `g.user`.
   * login_user()/logout_user(): abren y cierran sesión.
   * @login_required y @require_permission(...): protegen cada vista.
     Si falta un permiso -> 403 + evento ACCESS_DENIED en auditoría.
   * safe_next_url(): evita "open redirects" tras el login.

 POLÍTICA DE SESIÓN (teoría SSO p.93 "política de sesiones y tokens")
   * Caducidad por INACTIVIDAD: SESSION_IDLE_MINUTES (15 min por defecto).
   * Caducidad ABSOLUTA: SESSION_ABSOLUTE_HOURS (8 h por defecto).
   * Al iniciar sesión se borra la sesión anterior (anti fijación de sesión).
   * La cookie es HttpOnly + Secure + SameSite=Lax (ver create_app).

 RA: Bastionado RA4, PPS RA6 — OWASP 2025 A01 (Access Control), A07 (Auth)
=============================================================================
"""
from __future__ import annotations

from functools import wraps
from typing import Any, Callable, TypeVar
from urllib.parse import urlparse

from flask import abort, g, redirect, request, session, url_for

from ..audit.audit_log import AuditAction, AuditOutcome
from ..audit.recorder import record_event
from ..extensions import get_container
from ..security.rbac import Permission
from .user import AuthenticatedUser

SESSION_SID = "sid"
SESSION_USER = "user"

ViewFunc = TypeVar("ViewFunc", bound=Callable[..., Any])


def load_current_user() -> None:
    """before_request: valida la sesión en el servidor y carga g.user."""
    g.user = None
    g.session_expired = False
    sid = session.get(SESSION_SID)
    data = session.get(SESSION_USER)
    if not sid or not data:
        return
    container = get_container()
    settings = container.settings
    is_alive = container.sessions.validate(
        sid,
        idle_seconds=settings.session_idle_minutes * 60,
        absolute_seconds=settings.session_absolute_hours * 3600,
    )
    user = AuthenticatedUser.from_session(data)
    if not is_alive or user is None:
        record_event(AuditAction.SESSION_EXPIRED, AuditOutcome.SUCCESS,
                     actor=str(data.get("username", "desconocido")) if isinstance(data, dict) else None)
        session.clear()
        g.session_expired = True
        return
    g.user = user


def login_user(user: AuthenticatedUser, *, id_token: str | None = None) -> None:
    session.clear()   # anti fijación de sesión: nada de la sesión anónima sobrevive
    sid = get_container().sessions.create(user.username, id_token=id_token)
    session[SESSION_SID] = sid
    session[SESSION_USER] = user.to_session()
    session.permanent = True
    g.user = user


def logout_user() -> str | None:
    """Revoca la sesión en el servidor. Devuelve el id_token (para cerrar también el SSO)."""
    sid = session.get(SESSION_SID)
    id_token = None
    if sid:
        store = get_container().sessions
        id_token = store.id_token_for(sid)
        store.revoke(sid)
    session.clear()
    g.user = None
    return id_token


def safe_next_url(target: str | None) -> str | None:
    """Solo se admiten rutas RELATIVAS de nuestra app (evita open redirect)."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return None
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc:
        return None
    return target


def _redirect_to_login() -> Any:
    next_path = request.full_path if request.query_string else request.path
    return redirect(url_for("auth.login", next=next_path))


def login_required(view: ViewFunc) -> ViewFunc:
    @wraps(view)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if g.get("user") is None:
            return _redirect_to_login()
        return view(*args, **kwargs)
    return wrapper  # type: ignore[return-value]


def require_permission(*permissions: Permission) -> Callable[[ViewFunc], ViewFunc]:
    """Exige estar autenticado Y tener TODOS los permisos indicados."""
    def decorator(view: ViewFunc) -> ViewFunc:
        @wraps(view)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            user: AuthenticatedUser | None = g.get("user")
            if user is None:
                return _redirect_to_login()
            missing = [p.value for p in permissions if not user.can(p)]
            if missing:
                record_event(AuditAction.ACCESS_DENIED, AuditOutcome.DENIED, target=request.path, missing=missing)
                abort(403)
            return view(*args, **kwargs)
        return wrapper  # type: ignore[return-value]
    return decorator
