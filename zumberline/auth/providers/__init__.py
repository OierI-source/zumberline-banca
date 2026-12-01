"""
zumberline/auth/providers — Proveedores de identidad (polimorfismo).

  base.py           -> clase abstracta + errores genéricos de login
  ldap_provider.py  -> usuario/contraseña contra el directorio LDAP / AD
  oidc_provider.py  -> Single Sign-On con Keycloak (OpenID Connect)
  dev_provider.py   -> usuarios de demostración (solo desarrollo)
"""
from .base import (
    AccountWithoutAccessError,
    AuthenticationError,
    PasswordAuthProvider,
    ProviderUnavailableError,
)

__all__ = [
    "AccountWithoutAccessError",
    "AuthenticationError",
    "PasswordAuthProvider",
    "ProviderUnavailableError",
]
