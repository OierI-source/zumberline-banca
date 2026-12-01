"""
=============================================================================
 zumberline/auth/providers/oidc_provider.py — SINGLE SIGN-ON (KEYCLOAK)
-----------------------------------------------------------------------------
 QUÉ HACE
   Implementa el inicio de sesión único (SSO) con OpenID Connect contra
   Keycloak. Keycloak está federado con el MISMO directorio LDAP, de modo
   que el usuario usa su identidad corporativa común para entrar en la app
   de Calidad y en esta app Financiera iniciando sesión UNA sola vez.

 FLUJO (Authorization Code + PKCE)                      teoría SSO p.90-91
   1. /sso/login      -> redirige al usuario a Keycloak.
   2. Keycloak autentica (contraseña LDAP + MFA/OTP si está activado).
   3. /sso/callback   -> recibimos un "code" y lo cambiamos por tokens.
      Authlib comprueba automáticamente:
        - state  (anti-CSRF del flujo de login),
        - PKCE S256 (el code no sirve si lo intercepta otro),
        - firma del ID Token (JWT) con las claves públicas de Keycloak,
        - nonce, emisor (iss), audiencia (aud) y caducidad (exp).
   4. Leemos los grupos/roles del token y los traducimos a roles de la app.
   5. Logout: se cierra la sesión local Y la sesión SSO de Keycloak
      (end_session_endpoint), para no dejar sesiones abiertas.

 CONFIGURACIÓN NECESARIA EN KEYCLOAK (ver docs/SSO_KEYCLOAK.md)
   * Cliente "zumberline-finanzas" confidencial, flujo estándar, PKCE S256.
   * Mapper "groups" (Group Membership, sin ruta completa) en ID token y userinfo.
   * User Federation -> LDAP (el mismo directorio que usa el login directo).

 RA: Bastionado RA4 (SSO, autenticación centralizada), PPS RA6
=============================================================================
"""
from __future__ import annotations

import logging
from typing import Any, Mapping
from urllib.parse import urlencode

from authlib.integrations.base_client.errors import OAuthError
from authlib.integrations.flask_client import OAuth
from flask import Flask
from werkzeug.wrappers import Response

from ...security.rbac import roles_from_groups
from ..user import AuthenticatedUser
from .base import USERNAME_PATTERN, AccountWithoutAccessError, AuthenticationError, ProviderUnavailableError

logger = logging.getLogger(__name__)

OIDC_SCOPES = "openid profile email"


def user_from_claims(claims: Mapping[str, Any], group_role_map: Mapping[str, str], client_id: str) -> AuthenticatedUser:
    """
    Convierte los claims del token de Keycloak en AuthenticatedUser.
    Se aceptan como origen de roles: `groups`, `realm_access.roles`
    y `resource_access.<cliente>.roles`.
    """
    username = str(claims.get("preferred_username") or "").strip().lower()
    if not USERNAME_PATTERN.fullmatch(username):
        raise AuthenticationError("El token SSO no contiene un usuario válido")

    groups: list[str] = list(claims.get("groups") or [])
    groups += list((claims.get("realm_access") or {}).get("roles") or [])
    groups += list(((claims.get("resource_access") or {}).get(client_id) or {}).get("roles") or [])

    user = AuthenticatedUser(
        username=username,
        display_name=str(claims.get("name") or username),
        email=claims.get("email"),
        roles=roles_from_groups(groups, group_role_map),
        auth_source="sso",
    )
    if not user.has_access:
        raise AccountWithoutAccessError(f"{username} no pertenece a ningún grupo autorizado")
    return user


class OIDCProvider:
    name = "oidc"

    def __init__(self, app: Flask, *, issuer: str, client_id: str, client_secret: str,
                 group_role_map: Mapping[str, str]) -> None:
        self._client_id = client_id
        self._group_role_map = group_role_map
        self._oauth = OAuth(app)
        self._client = self._oauth.register(
            name="keycloak",
            client_id=client_id,
            client_secret=client_secret,
            server_metadata_url=f"{issuer}/.well-known/openid-configuration",
            client_kwargs={"scope": OIDC_SCOPES, "code_challenge_method": "S256"},
        )

    def start_login(self, redirect_uri: str) -> Response:
        try:
            return self._client.authorize_redirect(redirect_uri)
        except (OAuthError, OSError, ValueError) as exc:
            logger.error("No se pudo iniciar el SSO: %s", exc.__class__.__name__)
            raise ProviderUnavailableError("Keycloak no disponible") from exc

    def finish_login(self) -> tuple[AuthenticatedUser, str | None]:
        """Valida la respuesta de Keycloak. Devuelve (usuario, id_token para el logout)."""
        try:
            token = self._client.authorize_access_token()
            claims: dict[str, Any] = dict(token.get("userinfo") or {})
            # Los grupos pueden venir solo en el endpoint userinfo: se combinan.
            claims.update(self._client.userinfo(token=token) or {})
        except OAuthError as exc:
            logger.warning("Respuesta SSO rechazada: %s", exc.error)
            raise AuthenticationError("Respuesta SSO no válida") from exc
        except (OSError, ValueError) as exc:
            raise ProviderUnavailableError("Keycloak no disponible") from exc
        user = user_from_claims(claims, self._group_role_map, self._client_id)
        return user, token.get("id_token")

    def logout_url(self, id_token: str | None, post_logout_redirect_uri: str) -> str | None:
        try:
            metadata = self._client.load_server_metadata()
        except (OSError, ValueError):
            return None
        endpoint = metadata.get("end_session_endpoint")
        if not endpoint:
            return None
        params = {"post_logout_redirect_uri": post_logout_redirect_uri, "client_id": self._client_id}
        if id_token:
            params["id_token_hint"] = id_token
        return f"{endpoint}?{urlencode(params)}"
