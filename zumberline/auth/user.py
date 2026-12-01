"""
=============================================================================
 zumberline/auth/user.py — IDENTIDAD DEL USUARIO AUTENTICADO
-----------------------------------------------------------------------------
 QUÉ HACE
   AuthenticatedUser es la "identidad corporativa común": la misma clase
   representa a un usuario venga de LDAP (formulario) o de Keycloak (SSO).
   Es INMUTABLE (frozen): una vez creada, nadie puede "subirse" el rol.

 SE GUARDA EN LA SESIÓN SOLO LO MÍNIMO (no contraseñas, no tokens del banco).

 RA: PPS RA1/RA2 (clases, propiedades, métodos de clase), Bastionado RA4
=============================================================================
"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Mapping

from ..security.rbac import Permission, Role, max_card_limit_for, permissions_for

AUTH_SOURCES = frozenset({"ldap", "sso", "dev"})


@dataclass(frozen=True)
class AuthenticatedUser:
    username: str
    display_name: str
    email: str | None
    roles: frozenset[Role]
    auth_source: str

    # ---- Autorización -------------------------------------------------
    @property
    def permissions(self) -> frozenset[Permission]:
        return permissions_for(self.roles)

    def can(self, permission: Permission) -> bool:
        return permission in self.permissions

    @property
    def max_card_limit(self) -> Decimal:
        return max_card_limit_for(self.roles)

    @property
    def has_access(self) -> bool:
        """Identidad válida != acceso: sin roles reconocidos no hay acceso."""
        return bool(self.roles)

    # ---- Presentación -------------------------------------------------
    @property
    def role_labels(self) -> list[str]:
        return sorted(role.label for role in self.roles)

    @property
    def initials(self) -> str:
        parts = [p for p in self.display_name.split() if p]
        letters = "".join(p[0] for p in parts[:2]) or self.username[:2]
        return letters.upper()

    # ---- Serialización a la sesión -----------------------------------
    def to_session(self) -> dict[str, Any]:
        return {
            "username": self.username,
            "display_name": self.display_name,
            "email": self.email,
            "roles": sorted(role.value for role in self.roles),
            "auth_source": self.auth_source,
        }

    @classmethod
    def from_session(cls, data: Mapping[str, Any] | None) -> "AuthenticatedUser | None":
        """Reconstruye el usuario. Ante cualquier dato raro devuelve None (= no autenticado)."""
        if not isinstance(data, Mapping):
            return None
        try:
            roles = frozenset(Role(value) for value in data["roles"])
            source = str(data["auth_source"])
            if source not in AUTH_SOURCES:
                return None
            return cls(
                username=str(data["username"]),
                display_name=str(data["display_name"]),
                email=data.get("email"),
                roles=roles,
                auth_source=source,
            )
        except (KeyError, ValueError, TypeError):
            return None
