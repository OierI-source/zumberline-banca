"""
tests/test_views.py — PRUEBAS FUNCIONALES DE LAS PANTALLAS
Tarjetas (crear, revocar, compra, desbloqueo), movimientos (filtros y
exportación firmada), alertas y auditoría, contra el banco simulado.
"""
from __future__ import annotations

import io
import zipfile

from zumberline.crypto.signing import ReportSigner
from zumberline.extensions import get_container

from tests.fakes import ALERT_ID, BLOCKED_ID, PRIMARY_ID, VIRTUAL_ID


def test_panel_muestra_kpis(login_as):
    html = login_as("ana.admin").get("/").get_data(as_text=True)
    assert "Crédito disponible" in html
    assert "18.350,40 €" in html
    assert "Zumberline Industrial S.L." in html


def test_listado_de_tarjetas(login_as):
    html = login_as("david.consulta").get("/tarjetas").get_data(as_text=True)
    assert "**** **** **** 4821" in html
    assert "Nueva tarjeta virtual" not in html   # consulta no puede crear


def test_crear_tarjeta_virtual(login_as, fake_bank):
    response = login_as("bruno.operador").post("/tarjetas/nueva", data={
        "usage_type": "SINGLE_USE", "limit": "250.00", "expires_in_days": "7", "allowed_mcc": "", "merchant_restriction": "",
    })
    assert response.status_code == 302
    assert fake_bank.calls[0][0] == "create"


def test_operador_no_supera_su_nivel_de_autorizacion(login_as, fake_bank):
    response = login_as("bruno.operador").post("/tarjetas/nueva", data={
        "usage_type": "PERMANENT", "limit": "1500.00", "expires_in_days": "30",
    })
    assert response.status_code == 200
    assert "hasta 1.000,00 €" in response.get_data(as_text=True)
    assert fake_bank.calls == []


def test_admin_puede_crear_hasta_5000(login_as, fake_bank):
    response = login_as("ana.admin").post("/tarjetas/nueva", data={
        "usage_type": "PERMANENT", "limit": "4500.00", "expires_in_days": "30",
    })
    assert response.status_code == 302
    assert fake_bank.calls[0][0] == "create"


def test_validacion_de_entrada_rechaza_limite_negativo(login_as, fake_bank):
    response = login_as("ana.admin").post("/tarjetas/nueva", data={
        "usage_type": "PERMANENT", "limit": "-10", "expires_in_days": "30",
    })
    assert response.status_code == 200
    assert fake_bank.calls == []


def test_revocar_tarjeta_virtual(login_as, fake_bank):
    response = login_as("carla.riesgos").post(f"/tarjetas/{VIRTUAL_ID}/revocar")
    assert response.status_code == 302
    assert fake_bank.cards[VIRTUAL_ID].status == "REVOKED"


def test_no_se_puede_revocar_la_tarjeta_principal(login_as, fake_bank):
    client = login_as("ana.admin")
    client.post(f"/tarjetas/{PRIMARY_ID}/revocar")
    assert fake_bank.cards[PRIMARY_ID].status == "ACTIVE"


def test_simular_compra(login_as, fake_bank):
    response = login_as("bruno.operador").post(f"/tarjetas/{VIRTUAL_ID}/compra", data={
        "amount": "19.99", "merchant_name": "Proveedor Test", "merchant_country": "ES", "mcc": "7372",
    })
    assert response.status_code == 302
    assert "/movimientos/" in response.headers["Location"]


def test_solicitar_desbloqueo(login_as, fake_bank):
    response = login_as("bruno.operador").post(f"/tarjetas/{BLOCKED_ID}/desbloqueo", data={"reason": "Bloqueo por error"})
    assert response.status_code == 302
    assert fake_bank.calls[0][0] == "unblock"


def test_tarjeta_inexistente_da_404(login_as):
    assert login_as("ana.admin").get("/tarjetas/99999999-9999-4999-8999-999999999999").status_code == 404


def test_id_no_uuid_da_404(login_as):
    assert login_as("ana.admin").get("/tarjetas/1%20OR%201=1").status_code == 404


def test_movimientos_con_filtros(login_as):
    html = login_as("david.consulta").get("/movimientos?risk_level=HIGH").get_data(as_text=True)
    assert "Alto" in html


def test_exportacion_firmada_y_verificable(login_as, app):
    response = login_as("carla.riesgos").post("/movimientos/exportar")
    assert response.mimetype == "application/zip"
    archive = zipfile.ZipFile(io.BytesIO(response.data))
    names = archive.namelist()
    csv_name = next(n for n in names if n.endswith(".csv"))
    data, signature = archive.read(csv_name), archive.read(csv_name + ".sig")
    assert ReportSigner.verify(archive.read("clave_publica.pem"), data, signature)
    # Si se modifica un solo byte la firma deja de ser válida
    assert not ReportSigner.verify(archive.read("clave_publica.pem"), data + b"x", signature)


def test_consulta_no_puede_exportar(login_as):
    assert login_as("david.consulta").post("/movimientos/exportar").status_code == 403


def test_confirmar_alerta(login_as, fake_bank):
    response = login_as("carla.riesgos").post(f"/alertas/{ALERT_ID}/confirmar")
    assert response.status_code == 302
    assert fake_bank.alerts[ALERT_ID].status == "ACKNOWLEDGED"


def test_pagina_de_auditoria_muestra_integridad(login_as):
    html = login_as("eva.auditora").get("/auditoria").get_data(as_text=True)
    assert "Cadena íntegra" in html


def test_exportar_auditoria(login_as):
    response = login_as("eva.auditora").post("/auditoria/exportar")
    assert response.mimetype == "application/zip"


def test_verificar_auditoria(login_as):
    response = login_as("eva.auditora").post("/auditoria/verificar", follow_redirects=True)
    assert "Integridad verificada" in response.get_data(as_text=True)


def test_error_del_banco_muestra_mensaje_generico(login_as, fake_bank):
    from zumberline.mkd.exceptions import MKDUnavailableError

    def broken(*_args, **_kwargs):
        raise MKDUnavailableError("Timeout interno con detalles técnicos")

    fake_bank.list_cards = broken
    response = login_as("ana.admin").get("/tarjetas")
    html = response.get_data(as_text=True)
    assert response.status_code == 503
    assert "no está disponible" in html
    assert "Timeout interno" not in html   # el detalle técnico NO se filtra


def test_xss_en_nombre_de_comercio_se_escapa(login_as, fake_bank):
    fake_bank.transactions[0] = fake_bank.transactions[0].model_copy(update={"merchant_name": "<script>alert(1)</script>"})
    html = login_as("ana.admin").get("/movimientos").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_health(client):
    assert client.get("/salud").get_json() == {"status": "ok"}
