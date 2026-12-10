"""Pruebas del portal corporativo (sin red: proveedor de identidad simulado)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from flask import redirect

from portal import create_portal_app
from portal.auth import AuthError, PortalUser, SessionStore, user_from_claims
from portal.config import PortalConfigError, PortalSettings, load_portal_settings

BASE_ENV = {
    "APP_ENV": "testing",
    "PORTAL_SECRET_KEY": "x" * 40,
    "OIDC_ISSUER": "https://sso.example.test/realms/zumberline",
    "OIDC_CLIENT_ID": "zumberline-portal",
    "OIDC_CLIENT_SECRET": "secreto-de-pruebas",
}


class FakeIdP:
    def __init__(self) -> None:
        self.next_user: PortalUser | None = None
        self.fail = False
        self.logout_calls: list[tuple[str | None, str]] = []

    def start_login(self, redirect_uri: str):
        return redirect("https://sso.example.test/auth?redirect_uri=" + redirect_uri)

    def finish_login(self):
        if self.fail or self.next_user is None:
            raise AuthError("rechazado")
        return self.next_user, "id-token-de-pruebas"

    def logout_url(self, id_token, post_logout_redirect_uri):
        self.logout_calls.append((id_token, post_logout_redirect_uri))
        return "https://sso.example.test/logout"


def user(*groups: str) -> PortalUser:
    return PortalUser(username="unai", name="Unai", email=None, groups=frozenset(groups))


@pytest.fixture()
def idp() -> FakeIdP:
    return FakeIdP()


@pytest.fixture()
def client(idp: FakeIdP):
    app = create_portal_app(load_portal_settings(BASE_ENV), idp=idp)
    app.config["WTF_CSRF_ENABLED"] = False
    return app.test_client()


def login(client, idp: FakeIdP, *groups: str):
    idp.next_user = user(*groups)
    return client.get("/callback")


def test_salud(client):
    assert client.get("/salud").data == b"ok"


def test_sin_sesion_redirige_a_keycloak(client):
    r = client.get("/")
    assert r.status_code == 302 and r.headers["Location"].endswith("/login")
    r = client.get("/login")
    assert r.status_code == 302 and r.headers["Location"].startswith("https://sso.example.test/auth")


def test_usuario_con_acceso_a_las_dos_apps(client, idp):
    assert login(client, idp, "banca_gestion", "usuario").status_code == 302
    html = client.get("/").get_data(as_text=True)
    assert 'href="https://banca.zumberline.local/sso/login"' in html
    assert 'href="https://10.11.0.73/wp-login.php"' in html
    assert "tile-disabled" not in html


def test_admin_tecnico_ve_la_banca_en_gris(client, idp):
    login(client, idp, "admin_tecnico")
    html = client.get("/").get_data(as_text=True)
    assert "banca.zumberline.local" not in html          # la banca no es un enlace
    assert html.count("tile-disabled") == 1 and "tile-login" not in html
    assert 'href="https://10.11.0.73/wp-login.php"' in html


def test_sin_grupos_todo_en_gris(client, idp):
    login(client, idp)
    html = client.get("/").get_data(as_text=True)
    assert html.count("tile-disabled") == 2 and "no tiene acceso a ninguna" in html


def test_login_rechazado(client, idp):
    idp.fail = True
    assert client.get("/callback").status_code == 401
    assert client.get("/").status_code == 302


def test_logout_cierra_portal_y_keycloak(client, idp):
    login(client, idp, "banca_consulta")
    assert client.get("/logout").status_code == 405          # solo POST
    r = client.post("/logout")
    assert r.headers["Location"] == "https://sso.example.test/logout"
    assert idp.logout_calls[0][0] == "id-token-de-pruebas"
    assert client.get("/").status_code == 302                # ya no hay sesión


def test_tras_cerrar_sesion_portal_en_gris_que_lleva_al_login(client, idp):
    html = client.get("/adios").get_data(as_text=True)
    assert html.count("tile-login") == 2                     # los dos botones en gris...
    assert html.count('href="/login"') >= 3                  # ...que llevan a iniciar sesión (+ botón superior)
    assert "banca.zumberline.local" not in html and "Has cerrado sesión" in html
    login(client, idp, "usuario")
    assert client.get("/adios").status_code == 302           # con sesión, /adios vuelve al portal


def test_logout_en_https_con_csrf_y_referer(idp):
    env = {**BASE_ENV, "APP_ENV": "production"}
    app = create_portal_app(load_portal_settings(env), idp=idp)
    c = app.test_client()
    base = "https://portal.zumberline.local"
    idp.next_user = user("usuario")
    c.get("/callback", base_url=base)
    html = c.get("/", base_url=base).get_data(as_text=True)
    token = html.split('name="csrf_token" value="')[1].split('"')[0]
    assert c.get("/", base_url=base).headers["Referrer-Policy"] == "same-origin"
    r = c.post("/logout", base_url=base, data={"csrf_token": token}, headers={"Referer": base + "/"})
    assert r.status_code == 302 and r.headers["Location"] == "https://sso.example.test/logout"


def test_logout_exige_csrf(idp):
    app = create_portal_app(load_portal_settings(BASE_ENV), idp=idp)
    c = app.test_client()
    login(c, idp, "usuario")
    assert c.post("/logout").status_code == 400


def test_cabeceras_de_seguridad(client):
    h = client.get("/salud").headers
    assert "script-src 'none'" in h["Content-Security-Policy"]
    assert "form-action 'self' https://sso.example.test" in h["Content-Security-Policy"]
    assert h["X-Frame-Options"] == "DENY" and h["Cache-Control"] == "no-store"


def test_grupos_desde_claims():
    u = user_from_claims({"preferred_username": "Iker", "groups": ["/Banca_Consulta", "usuario"]})
    assert u.username == "iker" and u.groups == {"banca_consulta", "usuario"}
    with pytest.raises(AuthError):
        user_from_claims({"groups": []})


def test_sesion_caduca_por_inactividad():
    now = [datetime(2026, 1, 1, tzinfo=timezone.utc)]
    store = SessionStore(idle=timedelta(minutes=15), absolute=timedelta(hours=8), clock=lambda: now[0])
    sid = store.create(user("usuario"), None)
    now[0] += timedelta(minutes=10)
    assert store.get(sid) is not None
    now[0] += timedelta(minutes=16)
    assert store.get(sid) is None


def test_produccion_exige_https_y_secretos():
    with pytest.raises(PortalConfigError):
        load_portal_settings({**BASE_ENV, "APP_ENV": "production", "PORTAL_BANCA_URL": "http://banca"})
    with pytest.raises(PortalConfigError):
        load_portal_settings({**BASE_ENV, "PORTAL_SECRET_KEY": "corta"})
    assert isinstance(load_portal_settings({**BASE_ENV, "APP_ENV": "production"}), PortalSettings)
