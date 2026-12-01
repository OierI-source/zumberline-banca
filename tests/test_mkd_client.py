"""
tests/test_mkd_client.py — PRUEBAS DEL CLIENTE DEL WEB SERVICE
Se simula el servidor HTTP del banco con la librería `responses`.
"""
from __future__ import annotations

from decimal import Decimal
from uuid import uuid4

import pytest
import requests
import responses

from zumberline.mkd.client import MKDFintechClient, iter_all_pages
from zumberline.mkd.exceptions import (
    MKDAuthenticationError,
    MKDConfigurationError,
    MKDError,
    MKDNotFoundError,
    MKDPermissionError,
    MKDUnavailableError,
    MKDValidationError,
)
from zumberline.mkd.models import TransactionFilter, UsageType, VirtualCardRequest

BASE = "https://mkd.test"
API = f"{BASE}/api/v1"
TOKEN = {"access_token": "tok-1", "token_type": "bearer", "expires_in": 3600, "scopes": ["cards:read"]}
CARD = {
    "id": str(uuid4()), "type": "VIRTUAL", "status": "ACTIVE", "masked_pan": "**** 1234",
    "credit_limit": "100.00", "available_limit": "60.00", "is_single_use": True,
    "expires_at": "2027-01-01T00:00:00Z", "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
}


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture()
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture()
def client(clock) -> MKDFintechClient:
    return MKDFintechClient(BASE, "grupo", "secreto", clock=clock)


def test_rechaza_url_http():
    with pytest.raises(MKDConfigurationError):
        MKDFintechClient("http://banco.passerlabs.com", "a", "b")


def test_repr_no_muestra_el_secreto(client):
    assert "secreto" not in repr(client)


@responses.activate
def test_el_token_se_reutiliza_hasta_que_caduca(client, clock):
    responses.post(f"{API}/auth/token", json=TOKEN)
    responses.get(f"{API}/cards", json=[CARD])
    client.list_cards()
    client.list_cards()
    assert sum(1 for c in responses.calls if c.request.url.endswith("/auth/token")) == 1
    clock.now += 3600  # pasa una hora: el token caduca
    client.list_cards()
    assert sum(1 for c in responses.calls if c.request.url.endswith("/auth/token")) == 2


@responses.activate
def test_envia_bearer_y_parsea_tarjetas(client):
    responses.post(f"{API}/auth/token", json=TOKEN)
    responses.get(f"{API}/cards", json=[CARD])
    cards = client.list_cards()
    assert responses.calls[1].request.headers["Authorization"] == "Bearer tok-1"
    assert cards[0].available_limit == Decimal("60.00")
    assert cards[0].usage_percent == 40


@responses.activate
def test_401_renueva_el_token_una_vez(client):
    responses.post(f"{API}/auth/token", json=TOKEN)
    responses.get(f"{API}/cards", status=401, json={"detail": "expired"})
    responses.get(f"{API}/cards", json=[CARD])
    assert len(client.list_cards()) == 1


@responses.activate
def test_credenciales_invalidas(client):
    responses.post(f"{API}/auth/token", status=401, json={"detail": "Invalid sandbox API credentials."})
    with pytest.raises(MKDAuthenticationError):
        client.list_cards()


@pytest.mark.parametrize(("status", "error"), [(403, MKDPermissionError), (404, MKDNotFoundError),
                                                (422, MKDValidationError), (500, MKDUnavailableError)])
@responses.activate
def test_mapeo_de_errores_http(client, status, error):
    responses.post(f"{API}/auth/token", json=TOKEN)
    responses.get(f"{API}/cards", status=status, json={"detail": [{"loc": ["body", "limit"], "msg": "bad"}]})
    with pytest.raises(error):
        client.list_cards()


@responses.activate
def test_no_sigue_redirecciones(client):
    responses.post(f"{API}/auth/token", json=TOKEN)
    responses.get(f"{API}/cards", status=301, headers={"Location": "https://evil.example/"})
    with pytest.raises(MKDError):
        client.list_cards()


@responses.activate
def test_timeout(client):
    responses.post(f"{API}/auth/token", json=TOKEN)
    responses.get(f"{API}/cards", body=requests.Timeout())
    with pytest.raises(MKDUnavailableError):
        client.list_cards()


@responses.activate
def test_respuesta_inesperada_se_rechaza(client):
    responses.post(f"{API}/auth/token", json=TOKEN)
    responses.get(f"{API}/cards", json=[{"id": "no-es-uuid"}])
    with pytest.raises(MKDError):
        client.list_cards()


@responses.activate
def test_crear_tarjeta_envia_importe_como_texto(client):
    responses.post(f"{API}/auth/token", json=TOKEN)
    responses.post(f"{API}/cards/virtual", json=CARD, status=201)
    client.create_virtual_card(VirtualCardRequest(usage_type=UsageType.SINGLE_USE, limit=Decimal("99.5")))
    body = responses.calls[1].request.body
    assert b'"limit": "99.50"' in body


@responses.activate
def test_filtros_de_transacciones(client):
    responses.post(f"{API}/auth/token", json=TOKEN)
    responses.get(f"{API}/transactions", json=[])
    client.list_transactions(TransactionFilter(status="APPROVED", limit=10, offset=20))
    url = responses.calls[1].request.url
    assert "status=APPROVED" in url and "limit=10" in url and "offset=20" in url


def test_id_no_valido_no_llega_a_la_api(client):
    with pytest.raises(MKDNotFoundError):
        client.get_card("../../admin")  # type: ignore[arg-type]


def test_sin_credenciales():
    with pytest.raises(MKDConfigurationError):
        MKDFintechClient(BASE, "", "").list_cards()


def test_paginacion_con_tope():
    pages = [list(range(10)), list(range(10)), list(range(3))]
    result = iter_all_pages(lambda limit, offset: pages[offset // 10], page_size=10, max_items=100)
    assert len(result) == 23
    assert len(iter_all_pages(lambda limit, offset: list(range(10)), page_size=10, max_items=25)) == 25
