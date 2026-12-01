"""
=============================================================================
 zumberline/auth/providers/base.py — CONTRATO COMÚN DE LOS PROVEEDORES
-----------------------------------------------------------------------------
 QUÉ HACE
   Define la clase ABSTRACTA PasswordAuthProvider. LDAP y el proveedor de
   desarrollo la implementan (polimorfismo): la vista de login no sabe ni
   le importa contra qué sistema se valida la contraseña.

 MENSAJES DE ERROR GENÉRICOS (teoría Desarrollo seguro p.29)
   WordPress revelaba "la contraseña del usuario X es incorrecta" -> permite
   saber qué usuarios existen. Aquí, usuario inexistente y contraseña mala
   producen EXACTAMENTE el mismo mensaje.

 RA: PPS RA3 (clases abstractas, herencia, polimorfismo), Bastionado RA4
=============================================================================
"""
from __future__ import annotations

import re
from abc import ABC, abstractmethod

from ..user import AuthenticatedUser

# Validación de entrada ANTES de tocar el directorio (defensa en profundidad
# frente a inyección LDAP: solo se admiten caracteres seguros).
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
MAX_PASSWORD_LENGTH = 256   # evita DoS con contraseñas gigantes


class AuthenticationError(Exception):
    """Credenciales incorrectas (mensaje genérico, nunca dice qué falló)."""

    user_message = "Usuario o contraseña incorrectos."


class AccountWithoutAccessError(AuthenticationError):
    """Credenciales correctas pero el usuario no pertenece a ningún grupo autorizado."""

    user_message = "Tu identidad corporativa es válida, pero no tienes acceso a esta aplicación."


class ProviderUnavailableError(AuthenticationError):
    """No se puede contactar con el servicio de identidad (LDAP caído...)."""

    user_message = "El servicio de identidad no está disponible. Inténtalo más tarde."


def validate_credentials_format(username: str, password: str) -> str:
    """Normaliza y valida el formato. Lanza AuthenticationError si no es válido."""
    clean = (username or "").strip()
    if not USERNAME_PATTERN.fullmatch(clean):
        raise AuthenticationError("Formato de usuario no válido")
    # Contraseña vacía PROHIBIDA: en LDAP un bind con contraseña vacía es un
    # bind ANÓNIMO y el servidor responde "éxito" (vulnerabilidad clásica).
    if not password or len(password) > MAX_PASSWORD_LENGTH:
        raise AuthenticationError("Formato de contraseña no válido")
    return clean


class PasswordAuthProvider(ABC):
    """Proveedor que valida usuario + contraseña."""

    name: str = "abstract"

    @abstractmethod
    def authenticate(self, username: str, password: str) -> AuthenticatedUser:
        """Devuelve el usuario autenticado o lanza AuthenticationError."""
