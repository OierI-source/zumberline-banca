"""
tests/test_authorization.py — PRUEBAS DE AUTORIZACIÓN (RBAC)
"Disponer de una identidad válida no implica tener acceso a todo".
Matriz rol x pantalla: comprueba qué puede y qué NO puede hacer cada perfil.
"""
from __future__ import annotations

import pytest

from tests.fakes import ALERT_ID, BLOCKED_ID, VIRTUAL_ID

# (usuario, ruta, código esperado)
ACCESS_MATRIX = [
    ("ana.admin", "/", 200),
    ("ana.admin", "/auditoria", 200),
    ("bruno.operador", "/tarjetas/nueva", 200),
    ("bruno.operador", "/auditoria", 403),
    ("carla.riesgos", "/alertas", 200),
    ("carla.riesgos", "/tarjetas/nueva", 403),
    ("david.consulta", "/movimientos", 200),
    ("david.consulta", "/tarjetas/nueva", 403),
    ("david.consulta", f"/tarjetas/{VIRTUAL_ID}/compra", 403),
    ("eva.auditora", "/auditoria", 200),
    ("eva.auditora", "/tarjetas", 403),
    ("eva.auditora", "/alertas", 403),
]


@pytest.mark.parametrize(("username", "path", "expected"), ACCESS_MATRIX)
def test_matriz_de_acceso_por_rol(login_as, username, path, expected):
    client = login_as(username)
    assert client.get(path).status_code == expected


def test_auditor_es_redirigido_desde_el_panel(login_as):
    response = login_as("eva.auditora").get("/")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/auditoria")


def test_consulta_no_puede_revocar_aunque_fuerce_el_post(login_as, fake_bank):
    response = login_as("david.consulta").post(f"/tarjetas/{VIRTUAL_ID}/revocar")
    assert response.status_code == 403
    assert ("revoke", VIRTUAL_ID) not in fake_bank.calls


def test_operador_no_puede_confirmar_alertas(login_as, fake_bank):
    response = login_as("bruno.operador").post(f"/alertas/{ALERT_ID}/confirmar")
    assert response.status_code == 403
    assert fake_bank.calls == []


def test_acceso_denegado_queda_auditado(app, login_as):
    from zumberline.extensions import get_container

    login_as("david.consulta").get("/auditoria")
    with app.app_context():
        events = get_container().audit.list_events(action="ACCESS_DENIED")
    assert events and events[0].actor == "david.consulta"


def test_menu_solo_muestra_secciones_permitidas(login_as):
    html = login_as("david.consulta").get("/").get_data(as_text=True)
    assert 'href="/movimientos"' in html
    assert 'href="/auditoria"' not in html


def test_operador_no_ve_boton_desbloqueo_sin_bloqueo(login_as):
    html = login_as("bruno.operador").get(f"/tarjetas/{VIRTUAL_ID}").get_data(as_text=True)
    assert "Solicitar desbloqueo" not in html
    html_blocked = login_as("bruno.operador").get(f"/tarjetas/{BLOCKED_ID}").get_data(as_text=True)
    assert "Solicitar desbloqueo" in html_blocked


def test_sin_scope_del_banco_la_operacion_no_esta_disponible(make_app, fake_bank):
    fake_bank.scopes = frozenset({"cards:read", "transactions:read", "alerts:read"})  # sin cards:write
    app = make_app()
    client = app.test_client()
    client.post("/login", data={"username": "ana.admin", "password": "Prueba-Segura-2026!"})
    response = client.post("/tarjetas/nueva", data={"usage_type": "SINGLE_USE", "limit": "50", "expires_in_days": "5"})
    assert "no ha habilitado esta operación" in response.get_data(as_text=True)
    assert fake_bank.calls == []
