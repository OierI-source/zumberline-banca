"""
tests/test_auth.py — PRUEBAS DE AUTENTICACIÓN Y SESIÓN
(OWASP Testing Guide: pruebas de autenticación y de gestión de sesión)
"""
from __future__ import annotations

import re

from zumberline.audit.audit_log import AuditAction
from zumberline.extensions import get_container

from .conftest import DEMO_PASSWORD


def _audit_actions(app) -> list[str]:
    with app.app_context():
        return [e.action for e in get_container().audit.list_events(limit=100)]


def test_login_correcto_redirige_al_panel(client):
    response = client.post("/login", data={"username": "ana.admin", "password": DEMO_PASSWORD})
    assert response.status_code == 302
    assert response.headers["Location"] == "/"


def test_login_incorrecto_muestra_mensaje_generico(client):
    wrong_pass = client.post("/login", data={"username": "ana.admin", "password": "mala"})
    no_user = client.post("/login", data={"username": "noexiste", "password": "mala"})
    # Mismo mensaje y mismo código: no se puede saber qué usuarios existen
    assert wrong_pass.status_code == no_user.status_code == 401
    assert "Usuario o contraseña incorrectos" in wrong_pass.get_data(as_text=True)
    assert "Usuario o contraseña incorrectos" in no_user.get_data(as_text=True)


def test_bloqueo_de_cuenta_tras_intentos_fallidos(client, app):
    for _ in range(3):  # LOCKOUT_THRESHOLD=3 en conftest
        client.post("/login", data={"username": "bruno.operador", "password": "mala"})
    # Incluso con la contraseña CORRECTA la cuenta sigue bloqueada
    response = client.post("/login", data={"username": "bruno.operador", "password": DEMO_PASSWORD})
    assert response.status_code == 401
    assert "bloqueada temporalmente" in response.get_data(as_text=True)
    assert AuditAction.LOGIN_LOCKED.value in _audit_actions(app)


def test_identidad_valida_sin_grupo_no_tiene_acceso(client, app):
    response = client.post("/login", data={"username": "intruso", "password": DEMO_PASSWORD})
    assert response.status_code == 401
    assert "no tienes acceso" in response.get_data(as_text=True)
    assert AuditAction.LOGIN_NO_ACCESS.value in _audit_actions(app)


def test_inyeccion_en_usuario_se_rechaza(client):
    response = client.post("/login", data={"username": "*)(uid=*))(|(uid=*", "password": "x"})
    assert response.status_code == 401


def test_open_redirect_bloqueado(client):
    response = client.post("/login", data={"username": "ana.admin", "password": DEMO_PASSWORD,
                                           "next": "https://evil.example/robo"})
    assert response.headers["Location"] == "/"


def test_next_interno_permitido(client):
    response = client.post("/login", data={"username": "ana.admin", "password": DEMO_PASSWORD,
                                           "next": "/tarjetas"})
    assert response.headers["Location"] == "/tarjetas"


def test_logout_revoca_la_sesion_en_el_servidor(app, login_as):
    client = login_as("ana.admin")
    stolen_cookie = client.get_cookie("zl_session")
    client.post("/logout")
    # Un atacante que hubiera copiado la cookie ya no puede usarla
    attacker = app.test_client()
    attacker.set_cookie("zl_session", stolen_cookie.value)
    response = attacker.get("/")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_logout_solo_por_post(login_as):
    client = login_as("ana.admin")
    assert client.get("/logout").status_code == 405


def test_sesion_caduca_por_inactividad(make_app):
    app = make_app(SESSION_IDLE_MINUTES="1")
    client = app.test_client()
    client.post("/login", data={"username": "ana.admin", "password": DEMO_PASSWORD})
    with app.app_context():
        store = get_container().sessions
        store._clock = lambda: 10**12  # simulamos que ha pasado muchísimo tiempo
    response = client.get("/")
    assert response.status_code == 302


def test_csrf_obligatorio_en_formularios(make_app):
    app = make_app(csrf=True)
    client = app.test_client()
    response = client.post("/login", data={"username": "ana.admin", "password": DEMO_PASSWORD})
    assert response.status_code == 400  # sin token CSRF -> rechazado


def test_csrf_valido_permite_login(make_app):
    app = make_app(csrf=True)
    client = app.test_client()
    page = client.get("/login").get_data(as_text=True)
    token = re.search(r'name="csrf_token" type="hidden" value="([^"]+)"', page).group(1)
    response = client.post("/login", data={"username": "ana.admin", "password": DEMO_PASSWORD, "csrf_token": token})
    assert response.status_code == 302


def test_cookie_de_sesion_protegida(client):
    response = client.post("/login", data={"username": "ana.admin", "password": DEMO_PASSWORD})
    cookie = response.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_cabeceras_de_seguridad(client):
    headers = client.get("/login").headers
    assert "script-src 'self'" in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cache-Control"] == "no-store"
    assert "Server" not in headers
    assert headers["X-Request-ID"]


def test_login_auditado(client, app):
    client.post("/login", data={"username": "ana.admin", "password": DEMO_PASSWORD})
    app.test_client().post("/login", data={"username": "ana.admin", "password": "mala"})
    actions = _audit_actions(app)
    assert AuditAction.LOGIN_SUCCESS.value in actions
    assert AuditAction.LOGIN_FAILURE.value in actions
