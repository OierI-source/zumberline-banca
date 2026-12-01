"""
=============================================================================
 zumberline/auth/routes.py — PANTALLAS DE INICIO Y CIERRE DE SESIÓN
-----------------------------------------------------------------------------
 RUTAS
   GET/POST /login         formulario usuario/contraseña (LDAP)
   GET      /sso/login     inicia Single Sign-On con Keycloak
   GET      /sso/callback  vuelta desde Keycloak
   POST     /logout        cierra sesión local + SSO (POST + CSRF: un enlace
                           malicioso no puede cerrar tu sesión)

 DEFENSAS CONTRA ATAQUES AL LOGIN (teoría Autenticación p.59-60, Desarrollo
 seguro p.29 y p.34)
   * Rate limiting por IP (LOGIN_RATE_LIMIT)            -> fuerza bruta/DoS
   * Bloqueo temporal por cuenta tras N fallos          -> fuerza bruta
   * Mensaje de error genérico                          -> enumeración de usuarios
   * CSRF en el formulario                              -> login CSRF
   * Redirección "next" solo a rutas internas           -> open redirect
   * Todo intento (éxito, fallo, bloqueo) queda auditado
=============================================================================
"""
from __future__ import annotations

import logging
from typing import Any

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for
from flask_wtf import FlaskForm
from wtforms import HiddenField, PasswordField, StringField
from wtforms.validators import DataRequired, Length

from ..audit.audit_log import AuditAction, AuditOutcome
from ..audit.recorder import record_event
from ..extensions import get_container, limiter
from .providers.base import (
    MAX_PASSWORD_LENGTH,
    AccountWithoutAccessError,
    AuthenticationError,
    PasswordAuthProvider,
    ProviderUnavailableError,
)
from .session import login_user, logout_user, safe_next_url
from .user import AuthenticatedUser

logger = logging.getLogger(__name__)

bp = Blueprint("auth", __name__)

SSO_NEXT_KEY = "sso_next"


class LoginForm(FlaskForm):
    username = StringField("Usuario corporativo", validators=[DataRequired(), Length(max=64)])
    password = PasswordField("Contraseña", validators=[DataRequired(), Length(max=MAX_PASSWORD_LENGTH)])
    next = HiddenField()


def _login_rate_limit() -> str:
    return get_container().settings.login_rate_limit


def _authenticate(providers: tuple[PasswordAuthProvider, ...], username: str, password: str) -> AuthenticatedUser:
    """Prueba los proveedores en orden. Un fallo de credenciales en uno no impide probar el siguiente."""
    last_error: AuthenticationError = AuthenticationError("Sin proveedores")
    for provider in providers:
        try:
            return provider.authenticate(username, password)
        except AccountWithoutAccessError:
            raise
        except (ProviderUnavailableError, AuthenticationError) as exc:
            last_error = exc
    raise last_error


def _redirect_after_login(next_url: str | None) -> Any:
    return redirect(safe_next_url(next_url) or url_for("dashboard.index"))


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit(_login_rate_limit, methods=["POST"])
def login() -> Any:
    if g.get("user"):
        return redirect(url_for("dashboard.index"))
    container = get_container()
    form = LoginForm()
    if request.method == "GET":
        form.next.data = request.args.get("next", "")

    if form.validate_on_submit():
        username = form.username.data.strip()
        if container.lockout.is_locked(username):
            record_event(AuditAction.LOGIN_LOCKED, AuditOutcome.DENIED, actor=username)
            flash("Demasiados intentos fallidos. La cuenta está bloqueada temporalmente.", "error")
        else:
            try:
                user = _authenticate(container.password_providers, username, form.password.data)
            except AccountWithoutAccessError as exc:
                container.lockout.reset(username)
                record_event(AuditAction.LOGIN_NO_ACCESS, AuditOutcome.DENIED, actor=username)
                flash(exc.user_message, "error")
            except ProviderUnavailableError as exc:
                logger.error("Proveedor de identidad no disponible durante el login")
                flash(exc.user_message, "error")
            except AuthenticationError as exc:
                locked_now = container.lockout.register_failure(username)
                action = AuditAction.LOGIN_LOCKED if locked_now else AuditAction.LOGIN_FAILURE
                record_event(action, AuditOutcome.FAILURE, actor=username)
                flash(exc.user_message, "error")
            else:
                container.lockout.reset(username)
                next_url = form.next.data
                login_user(user)
                record_event(AuditAction.LOGIN_SUCCESS, AuditOutcome.SUCCESS, source=user.auth_source)
                return _redirect_after_login(next_url)

    return render_template(
        "auth/login.html",
        form=form,
        sso_enabled=container.oidc is not None,
        password_enabled=bool(container.password_providers),
        session_expired=g.get("session_expired", False),
    ), (401 if request.method == "POST" else 200)


@bp.get("/sso/login")
@limiter.limit("20 per minute")
def sso_login() -> Any:
    oidc = get_container().oidc
    if oidc is None:
        flash("El inicio de sesión único (SSO) no está habilitado.", "error")
        return redirect(url_for("auth.login"))
    session[SSO_NEXT_KEY] = safe_next_url(request.args.get("next")) or ""
    try:
        return oidc.start_login(url_for("auth.sso_callback", _external=True))
    except ProviderUnavailableError as exc:
        flash(exc.user_message, "error")
        return redirect(url_for("auth.login"))


@bp.get("/sso/callback")
@limiter.limit("20 per minute")
def sso_callback() -> Any:
    oidc = get_container().oidc
    if oidc is None:
        return redirect(url_for("auth.login"))
    next_url = session.pop(SSO_NEXT_KEY, "")
    try:
        user, id_token = oidc.finish_login()
    except AccountWithoutAccessError as exc:
        record_event(AuditAction.LOGIN_NO_ACCESS, AuditOutcome.DENIED, source="sso")
        flash(exc.user_message, "error")
        return redirect(url_for("auth.login"))
    except AuthenticationError as exc:
        record_event(AuditAction.LOGIN_FAILURE, AuditOutcome.FAILURE, source="sso")
        flash(exc.user_message, "error")
        return redirect(url_for("auth.login"))
    login_user(user, id_token=id_token)
    record_event(AuditAction.LOGIN_SUCCESS, AuditOutcome.SUCCESS, source="sso")
    return _redirect_after_login(next_url)


@bp.post("/logout")
def logout() -> Any:
    user = g.get("user")
    id_token = logout_user()
    if user is not None:
        record_event(AuditAction.LOGOUT, AuditOutcome.SUCCESS, actor=user.username)
    oidc = get_container().oidc
    if oidc is not None and id_token:
        sso_logout = oidc.logout_url(id_token, url_for("auth.login", _external=True))
        if sso_logout:
            return redirect(sso_logout)
    flash("Has cerrado sesión correctamente.", "success")
    return redirect(url_for("auth.login"))
