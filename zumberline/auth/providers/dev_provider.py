"""
=============================================================================
 zumberline/auth/providers/dev_provider.py — USUARIOS DE DEMOSTRACIÓN
-----------------------------------------------------------------------------
 QUÉ HACE
   Permite probar la app sin servidor LDAP. Hay un usuario por rol y uno
   ("intruso") con identidad válida pero SIN grupo autorizado, para
   demostrar en la defensa que "identidad válida != acceso".

 SEGURIDAD
   * PROHIBIDO en producción: config.py se niega a arrancar si se activa.
   * La contraseña común se recibe por variable de entorno y se guarda
     como HASH scrypt (werkzeug), nunca en claro.
   * Para usuarios inexistentes también se calcula un hash "señuelo" y así
     la respuesta tarda lo mismo -> no se puede adivinar qué usuarios
     existen midiendo tiempos (timing attack).

 RA: Bastionado RA5 (credenciales: hash de contraseñas)
=============================================================================
"""
from __future__ import annotations

from dataclasses import dataclass

from werkzeug.security import check_password_hash, generate_password_hash

from ...security.rbac import Role
from ..user import AuthenticatedUser
from .base import AccountWithoutAccessError, AuthenticationError, PasswordAuthProvider, validate_credentials_format


@dataclass(frozen=True)
class _DemoUser:
    display_name: str
    email: str
    roles: frozenset[Role]


DEMO_USERS: dict[str, _DemoUser] = {
    "ana.admin": _DemoUser("Ana Etxeberria", "ana.admin@zumberline.test", frozenset({Role.ADMIN})),
    "bruno.operador": _DemoUser("Bruno Garai", "bruno.operador@zumberline.test", frozenset({Role.OPERATOR})),
    "carla.riesgos": _DemoUser("Carla Urrutia", "carla.riesgos@zumberline.test", frozenset({Role.RISK_ANALYST})),
    "david.consulta": _DemoUser("David Arana", "david.consulta@zumberline.test", frozenset({Role.VIEWER})),
    "eva.auditora": _DemoUser("Eva Lasa", "eva.auditora@zumberline.test", frozenset({Role.AUDITOR})),
    "intruso": _DemoUser("Usuario sin permisos", "intruso@zumberline.test", frozenset()),
}


class DevAuthProvider(PasswordAuthProvider):
    name = "dev"

    def __init__(self, shared_password: str) -> None:
        if not shared_password:
            raise ValueError("DEV_USERS_PASSWORD no puede estar vacío")
        self._password_hash = generate_password_hash(shared_password, method="scrypt")
        self._decoy_hash = generate_password_hash("señuelo-para-tiempos-constantes", method="scrypt")

    def authenticate(self, username: str, password: str) -> AuthenticatedUser:
        clean = validate_credentials_format(username, password).lower()
        demo = DEMO_USERS.get(clean)
        expected_hash = self._password_hash if demo else self._decoy_hash
        password_ok = check_password_hash(expected_hash, password)
        if demo is None or not password_ok:
            raise AuthenticationError("Credenciales no válidas")
        user = AuthenticatedUser(
            username=clean,
            display_name=demo.display_name,
            email=demo.email,
            roles=demo.roles,
            auth_source="dev",
        )
        if not user.has_access:
            raise AccountWithoutAccessError(f"{clean} no pertenece a ningún grupo autorizado")
        return user
