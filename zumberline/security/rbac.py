"""
=============================================================================
 zumberline/security/rbac.py — CONTROL DE ACCESO BASADO EN ROLES (RBAC)
-----------------------------------------------------------------------------
 QUÉ HACE
   Define los ROLES de la aplicación, los PERMISOS (operaciones) y qué
   permisos tiene cada rol. Es la "tabla de verdad" de la autorización.

 REQUISITO DEL RETO
   "Disponer de una identidad válida NO deberá implicar automáticamente
    tener acceso a todos los recursos (...) cada usuario únicamente podrá
    acceder a la información y realizar las operaciones correspondientes
    a su PERFIL y NIVEL DE AUTORIZACIÓN."

 TEORÍA
   * WS Seguridad p.120 "Control de acceso basado en roles: asignar permisos
     y roles específicos (...) restringiendo el acceso a ciertas operaciones".
   * Desarrollo seguro p.29-30 "Roles y permisos / Gestión de roles".
   * Active Directory p.76 "Segregación de privilegios".
   * OWASP Top 10 2025 A01 Broken Access Control.

 PRINCIPIOS APLICADOS
   1. Denegar por defecto: un usuario sin rol reconocido NO entra.
   2. Mínimo privilegio: cada rol solo tiene lo imprescindible.
   3. Nivel de autorización: además del permiso, el IMPORTE máximo con el
      que cada rol puede crear tarjetas está limitado (ROLE_CARD_LIMITS).
   4. Doble barrera: el permiso de la app Y el scope que el banco concede
      al token del grupo (PERMISSION_SCOPES) deben cumplirse a la vez.

 ORIGEN DE LOS ROLES
   Grupos de LDAP / Keycloak -> GROUP_ROLE_MAP (config.py) -> Role.

 RA: Bastionado RA4 (control de acceso), PPS RA5/RA6
=============================================================================
"""
from __future__ import annotations

from decimal import Decimal
from enum import Enum
from typing import Iterable, Mapping


class Role(str, Enum):
    ADMIN = "ADMIN"                 # Administrador financiero: todas las operaciones
    OPERATOR = "OPERATOR"           # Operador de tarjetas: crea/gestiona tarjetas virtuales
    RISK_ANALYST = "RISK_ANALYST"   # Analista de riesgos: alertas, fraude, exportación
    VIEWER = "VIEWER"               # Consulta: solo lectura
    AUDITOR = "AUDITOR"             # Auditor: registro de auditoría (trazabilidad)

    @property
    def label(self) -> str:
        return ROLE_LABELS[self]


ROLE_LABELS: Mapping[Role, str] = {
    Role.ADMIN: "Administración",
    Role.OPERATOR: "Operador de tarjetas",
    Role.RISK_ANALYST: "Analista de riesgos",
    Role.VIEWER: "Consulta",
    Role.AUDITOR: "Auditoría",
}


class Permission(str, Enum):
    DASHBOARD_VIEW = "dashboard:view"
    CARDS_VIEW = "cards:view"
    CARDS_CREATE = "cards:create"
    CARDS_REVOKE = "cards:revoke"
    CARDS_AUTHORIZE = "cards:authorize"     # simular compras con tarjeta virtual
    CARDS_UNBLOCK = "cards:unblock"         # solicitar desbloqueo
    TRANSACTIONS_VIEW = "transactions:view"
    TRANSACTIONS_EXPORT = "transactions:export"
    ALERTS_VIEW = "alerts:view"
    ALERTS_ACK = "alerts:acknowledge"
    AUDIT_VIEW = "audit:view"
    AUDIT_EXPORT = "audit:export"


P = Permission  # alias para que la tabla sea legible

ROLE_PERMISSIONS: Mapping[Role, frozenset[Permission]] = {
    Role.ADMIN: frozenset(Permission),
    Role.OPERATOR: frozenset({
        P.DASHBOARD_VIEW, P.CARDS_VIEW, P.CARDS_CREATE, P.CARDS_REVOKE,
        P.CARDS_AUTHORIZE, P.CARDS_UNBLOCK, P.TRANSACTIONS_VIEW, P.ALERTS_VIEW,
    }),
    Role.RISK_ANALYST: frozenset({
        P.DASHBOARD_VIEW, P.CARDS_VIEW, P.CARDS_REVOKE, P.TRANSACTIONS_VIEW,
        P.TRANSACTIONS_EXPORT, P.ALERTS_VIEW, P.ALERTS_ACK,
    }),
    Role.VIEWER: frozenset({
        P.DASHBOARD_VIEW, P.CARDS_VIEW, P.TRANSACTIONS_VIEW, P.ALERTS_VIEW,
    }),
    Role.AUDITOR: frozenset({
        P.AUDIT_VIEW, P.AUDIT_EXPORT, P.TRANSACTIONS_VIEW,
    }),
}

# Nivel de autorización: límite máximo (EUR) al CREAR una tarjeta virtual.
ROLE_CARD_LIMITS: Mapping[Role, Decimal] = {
    Role.ADMIN: Decimal("5000.00"),     # máximo que permite la API
    Role.OPERATOR: Decimal("5.00"),       # DEMO: antes 1000.00
}

# Scope de la API del banco que necesita cada permiso (segunda barrera).
PERMISSION_SCOPES: Mapping[Permission, str] = {
    P.CARDS_VIEW: "cards:read",
    P.CARDS_CREATE: "cards:write",
    P.CARDS_REVOKE: "cards:write",
    P.CARDS_AUTHORIZE: "cards:write",
    P.CARDS_UNBLOCK: "cards:write",
    P.TRANSACTIONS_VIEW: "transactions:read",
    P.TRANSACTIONS_EXPORT: "transactions:read",
    P.ALERTS_VIEW: "alerts:read",
    P.ALERTS_ACK: "alerts:write",
}


def roles_from_groups(groups: Iterable[str], group_role_map: Mapping[str, str]) -> frozenset[Role]:
    """
    Traduce grupos del directorio (LDAP/Keycloak) a roles de la app.
    Los grupos desconocidos se IGNORAN (denegar por defecto).
    Acepta "zl-operadores", "/zl-operadores" (Keycloak) o un DN
    completo "cn=zl-operadores,ou=groups,dc=...".
    """
    roles: set[Role] = set()
    for raw in groups:
        name = _group_name(raw)
        role_name = group_role_map.get(name)
        if role_name and role_name in Role.__members__:
            roles.add(Role[role_name])
    return frozenset(roles)


def _group_name(raw: str) -> str:
    value = raw.strip().lstrip("/").lower()
    if value.startswith("cn="):
        value = value.split(",", 1)[0][3:]
    return value


def permissions_for(roles: Iterable[Role]) -> frozenset[Permission]:
    granted: set[Permission] = set()
    for role in roles:
        granted |= ROLE_PERMISSIONS.get(role, frozenset())
    return frozenset(granted)


def max_card_limit_for(roles: Iterable[Role]) -> Decimal:
    """Mayor límite de tarjeta permitido por cualquiera de los roles (0 si ninguno)."""
    return max((ROLE_CARD_LIMITS.get(role, Decimal("0")) for role in roles), default=Decimal("0"))
