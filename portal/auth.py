"""
portal/auth.py — Inicio de sesión con Keycloak y sesiones del portal.

 * OIDCClient: Authorization Code + PKCE (S256). Authlib valida el ID token
   (firma con las claves JWKS de Keycloak, emisor, audiencia, caducidad y
   nonce) antes de devolver los datos del usuario.
 * SessionStore: las sesiones viven en la MEMORIA del servidor; la cookie
   del navegador solo lleva un identificador aleatorio. El ID token (para el
   cierre de sesión en Keycloak) nunca sale del servidor.
"""
from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping, Protocol
from urllib.parse import urlencode

OIDC_SCOPES = "openid profile email"


class AuthError(Exception):
    """Inicio de sesión no válido o proveedor de identidad no disponible."""


@dataclass(frozen=True)
class PortalUser:
    username: str
    name: str
    email: str | None
    groups: frozenset[str]


def user_from_claims(claims: Mapping[str, Any]) -> PortalUser:
    username = str(claims.get("preferred_username") or "").strip().lower()
    if not username:
        raise AuthError("El token no identifica al usuario")
    groups = frozenset(str(g).strip().lstrip("/").lower() for g in (claims.get("groups") or []) if str(g).strip())
    return PortalUser(username=username, name=str(claims.get("name") or username),
                      email=claims.get("email"), groups=groups)


class IdentityProvider(Protocol):
    def start_login(self, redirect_uri: str) -> Any: ...
    def finish_login(self) -> tuple[PortalUser, str | None]: ...
    def logout_url(self, id_token: str | None, post_logout_redirect_uri: str) -> str | None: ...


class OIDCClient:
    """Adaptador de Authlib para Keycloak."""

    def __init__(self, app: Any, *, issuer: str, client_id: str, client_secret: str) -> None:
        from authlib.integrations.flask_client import OAuth  # import diferido (tests sin red)

        self._client_id = client_id
        oauth = OAuth(app)
        self._client = oauth.register(
            name="keycloak",
            client_id=client_id,
            client_secret=client_secret,
            server_metadata_url=f"{issuer}/.well-known/openid-configuration",
            client_kwargs={"scope": OIDC_SCOPES, "code_challenge_method": "S256"},
        )

    def start_login(self, redirect_uri: str) -> Any:
        try:
            return self._client.authorize_redirect(redirect_uri)
        except (OSError, ValueError) as exc:
            raise AuthError("Keycloak no disponible") from exc

    def finish_login(self) -> tuple[PortalUser, str | None]:
        from authlib.integrations.base_client.errors import OAuthError

        try:
            token = self._client.authorize_access_token()
            claims: dict[str, Any] = dict(token.get("userinfo") or {})
            claims.update(self._client.userinfo(token=token) or {})
        except (OAuthError, OSError, ValueError, KeyError) as exc:
            raise AuthError("Respuesta de Keycloak no válida") from exc
        return user_from_claims(claims), token.get("id_token")

    def logout_url(self, id_token: str | None, post_logout_redirect_uri: str) -> str | None:
        try:
            endpoint = self._client.load_server_metadata().get("end_session_endpoint")
        except (OSError, ValueError):
            return None
        if not endpoint:
            return None
        params = {"post_logout_redirect_uri": post_logout_redirect_uri, "client_id": self._client_id}
        if id_token:
            params["id_token_hint"] = id_token
        return f"{endpoint}?{urlencode(params)}"


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class SessionEntry:
    user: PortalUser
    id_token: str | None
    created: datetime
    last_seen: datetime


@dataclass
class SessionStore:
    """Sesiones en memoria con caducidad por inactividad y absoluta."""

    idle: timedelta
    absolute: timedelta
    clock: Callable[[], datetime] = _now
    _entries: dict[str, SessionEntry] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def create(self, user: PortalUser, id_token: str | None) -> str:
        sid = secrets.token_urlsafe(32)
        now = self.clock()
        with self._lock:
            self._purge(now)
            self._entries[sid] = SessionEntry(user, id_token, now, now)
        return sid

    def get(self, sid: str) -> SessionEntry | None:
        now = self.clock()
        with self._lock:
            entry = self._entries.get(sid)
            if entry is None:
                return None
            if now - entry.last_seen > self.idle or now - entry.created > self.absolute:
                del self._entries[sid]
                return None
            entry.last_seen = now
            return entry

    def delete(self, sid: str) -> SessionEntry | None:
        with self._lock:
            return self._entries.pop(sid, None)

    def _purge(self, now: datetime) -> None:
        expired = [k for k, e in self._entries.items()
                   if now - e.last_seen > self.idle or now - e.created > self.absolute]
        for key in expired:
            del self._entries[key]
