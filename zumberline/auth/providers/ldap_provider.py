"""
=============================================================================
 zumberline/auth/providers/ldap_provider.py — AUTENTICACIÓN CONTRA LDAP
-----------------------------------------------------------------------------
 QUÉ HACE (flujo "search & bind", el estándar en aplicaciones empresariales)
   1. Se conecta con una CUENTA DE SERVICIO de solo lectura.
   2. Busca el DN del usuario por su uid (o sAMAccountName en Active Directory).
   3. Hace BIND con el DN del usuario y SU contraseña -> si el servidor LDAP
      lo acepta, la contraseña es correcta. La app NUNCA guarda contraseñas.
   4. Busca los grupos del usuario y los traduce a ROLES (security/rbac.py).
   5. Si no tiene ningún grupo autorizado -> acceso denegado aunque la
      contraseña sea correcta ("identidad válida != acceso").

 SEGURIDAD (teoría LDAP p.81 y p.85, AD p.75-76)
   * "LDAP sobre SSL/TLS (LDAPS)": ldaps:// o StartTLS con validación del
     certificado del servidor (CERT_REQUIRED). En producción es obligatorio
     (config.py lo comprueba).
   * "Autenticación BIND ... evitar usuario anónimo": la búsqueda se hace con
     cuenta de servicio y se rechazan contraseñas vacías (un bind con
     contraseña vacía es ANÓNIMO y "tiene éxito").
   * "Protección contra inyecciones LDAP": el usuario se valida con una
     expresión regular (base.py) y además se escapa con escape_filter_chars.
     Ejemplo de ataque bloqueado:  usuario = "*)(uid=*))(|(uid=*"
   * "Filtrado de consultas": solo se piden los atributos imprescindibles y
     se limita el número de resultados (size_limit).
   * Timeouts de conexión y de respuesta.

 RA: Bastionado RA4 (autenticación) y RA5 (credenciales), PPS RA6
=============================================================================
"""
from __future__ import annotations

import logging
import ssl
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from ldap3 import NONE, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

from ...security.rbac import roles_from_groups
from ..user import AuthenticatedUser
from .base import (
    AccountWithoutAccessError,
    AuthenticationError,
    PasswordAuthProvider,
    ProviderUnavailableError,
    validate_credentials_format,
)

logger = logging.getLogger(__name__)

# Atributos de login admitidos: uid (OpenLDAP) o sAMAccountName (Active Directory)
ALLOWED_USER_ATTRS = frozenset({"uid", "sAMAccountName", "userPrincipalName", "cn"})
USER_ATTRIBUTES = ["cn", "displayName", "mail", "memberOf"]

ConnectionFactory = Callable[[str, str], Connection]


@dataclass(frozen=True)
class LDAPSettings:
    url: str
    bind_dn: str
    bind_password: str
    user_base_dn: str
    group_base_dn: str
    group_role_map: Mapping[str, str]
    user_attr: str = "uid"
    user_object_class: str = "inetOrgPerson"   # "user" en Active Directory
    start_tls: bool = True
    ca_cert_file: str = ""
    connect_timeout: int = 5
    receive_timeout: int = 10


class LDAPAuthProvider(PasswordAuthProvider):
    name = "ldap"

    def __init__(self, settings: LDAPSettings, connection_factory: ConnectionFactory | None = None) -> None:
        if settings.user_attr not in ALLOWED_USER_ATTRS:
            raise ValueError(f"LDAP_USER_ATTR no permitido: {settings.user_attr}")
        self._settings = settings
        self._factory = connection_factory or self._default_connection

    # ------------------------------------------------------------------
    # Conexión cifrada
    # ------------------------------------------------------------------
    def _default_connection(self, user: str, password: str) -> Connection:
        s = self._settings
        tls = Tls(
            validate=ssl.CERT_REQUIRED,                  # se valida el certificado del servidor
            version=ssl.PROTOCOL_TLS_CLIENT,
            ca_certs_file=s.ca_cert_file or None,
        )
        server = Server(
            s.url,
            use_ssl=s.url.lower().startswith("ldaps://"),
            tls=tls,
            get_info=NONE,
            connect_timeout=s.connect_timeout,
        )
        return Connection(
            server,
            user=user,
            password=password,
            receive_timeout=s.receive_timeout,
            read_only=True,           # la app nunca modifica el directorio
            raise_exceptions=False,
        )

    def _bind(self, user: str, password: str) -> Connection | None:
        """Abre conexión (StartTLS si procede) y hace bind. None si el bind falla."""
        conn = self._factory(user, password)
        uses_ldaps = self._settings.url.lower().startswith("ldaps://")
        if self._settings.start_tls and not uses_ldaps:
            conn.open()
            if not conn.start_tls():
                raise ProviderUnavailableError("No se pudo establecer StartTLS con LDAP")
        if not conn.bind():
            conn.unbind()
            return None
        return conn

    def _service_connection(self) -> Connection:
        conn = self._bind(self._settings.bind_dn, self._settings.bind_password)
        if conn is None:
            raise ProviderUnavailableError("La cuenta de servicio LDAP ha sido rechazada")
        return conn

    # ------------------------------------------------------------------
    # Flujo de autenticación
    # ------------------------------------------------------------------
    def authenticate(self, username: str, password: str) -> AuthenticatedUser:
        clean = validate_credentials_format(username, password)
        try:
            service = self._service_connection()
            try:
                found = self._find_user(service, clean)
            finally:
                service.unbind()
            if found is None:
                raise AuthenticationError("Usuario no encontrado")
            user_dn, attributes = found

            user_conn = self._bind(user_dn, password)   # <- aquí se comprueba la contraseña
            if user_conn is None:
                raise AuthenticationError("Contraseña rechazada por LDAP")
            user_conn.unbind()

            service = self._service_connection()
            try:
                groups = self._find_groups(service, user_dn) | set(attributes.get("memberOf", []))
            finally:
                service.unbind()
        except LDAPException as exc:
            logger.error("Error de comunicación con LDAP: %s", exc.__class__.__name__)
            raise ProviderUnavailableError("LDAP no disponible") from exc

        roles = roles_from_groups(groups, self._settings.group_role_map)
        user = AuthenticatedUser(
            username=clean,
            display_name=_first(attributes.get("displayName")) or _first(attributes.get("cn")) or clean,
            email=_first(attributes.get("mail")),
            roles=roles,
            auth_source="ldap",
        )
        if not user.has_access:
            raise AccountWithoutAccessError(f"{clean} no pertenece a ningún grupo autorizado")
        return user

    def _find_user(self, conn: Connection, username: str) -> tuple[str, dict[str, list[str]]] | None:
        attr = self._settings.user_attr
        object_class = escape_filter_chars(self._settings.user_object_class)
        search_filter = f"(&(objectClass={object_class})({attr}={escape_filter_chars(username)}))"
        conn.search(
            search_base=self._settings.user_base_dn,
            search_filter=search_filter,
            search_scope=SUBTREE,
            attributes=USER_ATTRIBUTES,
            size_limit=2,
        )
        if len(conn.entries) != 1:   # 0 = no existe; 2 = ambigüedad -> se rechaza
            return None
        entry = conn.entries[0]
        attributes = {
            name: _as_list(entry[name].value)
            for name in USER_ATTRIBUTES
            if name in entry.entry_attributes
        }
        return entry.entry_dn, attributes

    def _find_groups(self, conn: Connection, user_dn: str) -> set[str]:
        escaped_dn = escape_filter_chars(user_dn)
        # Vale para groupOfNames / groupOfUniqueNames (OpenLDAP) y group (AD)
        search_filter = f"(|(member={escaped_dn})(uniqueMember={escaped_dn}))"
        conn.search(
            search_base=self._settings.group_base_dn,
            search_filter=search_filter,
            search_scope=SUBTREE,
            attributes=["cn"],
            size_limit=100,
        )
        return {str(entry["cn"].value) for entry in conn.entries if "cn" in entry.entry_attributes}


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return [str(value)]


def _first(values: list[str] | None) -> str | None:
    return values[0] if values else None
