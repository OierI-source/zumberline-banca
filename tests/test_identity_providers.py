"""
tests/test_identity_providers.py — PRUEBAS DE LDAP Y SSO (OIDC)
LDAP se prueba contra un directorio SIMULADO en memoria (ldap3 MOCK_SYNC)
con la misma estructura que el LDIF de deploy/ldap/.
"""
from __future__ import annotations

import pytest
from ldap3 import MOCK_SYNC, OFFLINE_SLAPD_2_4, Connection, Server

from zumberline.auth.providers.base import AccountWithoutAccessError, AuthenticationError
from zumberline.auth.providers.ldap_provider import LDAPAuthProvider, LDAPSettings
from zumberline.auth.providers.oidc_provider import user_from_claims
from zumberline.security.rbac import Role

BASE = "dc=zumberline,dc=local"
SERVICE_DN = f"cn=svc-finanzas,ou=servicios,{BASE}"
GROUP_MAP = {"zl-operadores": "OPERATOR", "zl-administradores": "ADMIN"}


@pytest.fixture()
def ldap_provider() -> LDAPAuthProvider:
    server = Server("mock_ldap", get_info=OFFLINE_SLAPD_2_4)
    setup = Connection(server, user=SERVICE_DN, password="svc-pass", client_strategy=MOCK_SYNC)
    setup.strategy.add_entry(SERVICE_DN, {"objectClass": ["person"], "cn": "svc-finanzas", "userPassword": "svc-pass"})
    for uid, name in (("bruno", "Bruno Garai"), ("intruso", "Sin Grupo")):
        setup.strategy.add_entry(f"uid={uid},ou=usuarios,{BASE}", {
            "objectClass": ["inetOrgPerson"], "uid": uid, "cn": name, "sn": name.split()[-1],
            "mail": f"{uid}@zumberline.local", "userPassword": "Clave-123",
        })
    setup.strategy.add_entry(f"cn=zl-operadores,ou=grupos,{BASE}", {
        "objectClass": ["groupOfNames"], "cn": "zl-operadores", "member": [f"uid=bruno,ou=usuarios,{BASE}"],
    })

    def factory(user: str, password: str) -> Connection:
        return Connection(server, user=user, password=password, client_strategy=MOCK_SYNC)

    settings = LDAPSettings(
        url="ldaps://mock", bind_dn=SERVICE_DN, bind_password="svc-pass",
        user_base_dn=f"ou=usuarios,{BASE}", group_base_dn=f"ou=grupos,{BASE}",
        group_role_map=GROUP_MAP, start_tls=False,
    )
    return LDAPAuthProvider(settings, connection_factory=factory)


def test_ldap_login_correcto_con_roles(ldap_provider):
    user = ldap_provider.authenticate("bruno", "Clave-123")
    assert user.roles == {Role.OPERATOR}
    assert user.display_name == "Bruno Garai"
    assert user.auth_source == "ldap"


def test_ldap_contrasena_incorrecta(ldap_provider):
    with pytest.raises(AuthenticationError):
        ldap_provider.authenticate("bruno", "mala")


def test_ldap_usuario_inexistente(ldap_provider):
    with pytest.raises(AuthenticationError):
        ldap_provider.authenticate("nadie", "Clave-123")


def test_ldap_contrasena_vacia_no_hace_bind_anonimo(ldap_provider):
    with pytest.raises(AuthenticationError):
        ldap_provider.authenticate("bruno", "")


def test_ldap_inyeccion_bloqueada(ldap_provider):
    with pytest.raises(AuthenticationError):
        ldap_provider.authenticate("*)(uid=*", "Clave-123")
    with pytest.raises(AuthenticationError):
        ldap_provider.authenticate("*", "Clave-123")


def test_ldap_usuario_sin_grupo_autorizado(ldap_provider):
    with pytest.raises(AccountWithoutAccessError):
        ldap_provider.authenticate("intruso", "Clave-123")


def test_ldap_atributo_de_usuario_no_permitido():
    with pytest.raises(ValueError):
        LDAPAuthProvider(LDAPSettings(url="ldaps://x", bind_dn="a", bind_password="b", user_base_dn="c",
                                      group_base_dn="d", group_role_map={}, user_attr="objectClass"))


# ---------------- SSO (claims del token de Keycloak) ----------------
def test_oidc_roles_desde_grupos_y_roles_de_realm():
    claims = {"preferred_username": "Ana.Admin", "name": "Ana", "email": "a@z",
              "groups": ["/zl-operadores"], "realm_access": {"roles": ["zl-administradores", "offline_access"]}}
    user = user_from_claims(claims, GROUP_MAP, "zumberline-finanzas")
    assert user.username == "ana.admin"
    assert user.roles == {Role.OPERATOR, Role.ADMIN}
    assert user.auth_source == "sso"


def test_oidc_roles_de_cliente():
    claims = {"preferred_username": "bruno", "resource_access": {"zumberline-finanzas": {"roles": ["zl-operadores"]}}}
    assert user_from_claims(claims, GROUP_MAP, "zumberline-finanzas").roles == {Role.OPERATOR}


def test_oidc_sin_roles_no_tiene_acceso():
    with pytest.raises(AccountWithoutAccessError):
        user_from_claims({"preferred_username": "x", "groups": ["otro"]}, GROUP_MAP, "c")


def test_oidc_usuario_invalido():
    with pytest.raises(AuthenticationError):
        user_from_claims({"preferred_username": "<script>"}, GROUP_MAP, "c")
