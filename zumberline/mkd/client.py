"""
=============================================================================
 zumberline/mkd/client.py — CLIENTE DEL WEB SERVICE REST DE MKD FINTECH
-----------------------------------------------------------------------------
 QUÉ HACE
   Es la ÚNICA clase de la aplicación que habla con la API del banco
   (https://banco.passerlabs.com/api/v1). Implementa las 13 operaciones:

     Autenticación ... POST /auth/token, GET /auth/me
     Tarjetas ........ GET /cards, GET /cards/{id}, POST /cards/virtual,
                       POST /cards/{id}/authorize, POST /cards/{id}/revoke,
                       POST /cards/{id}/unblock-requests
     Movimientos ..... GET /transactions, GET /transactions/{id}
     Alertas ......... GET /alerts, GET /alerts/{id},
                       POST /alerts/{id}/acknowledge

 MEDIDAS DE SEGURIDAD (contrastadas con la teoría de Web Services Seguridad)
   1. HTTPS obligatorio (p.115, p.127). Se rechaza cualquier URL http://.
   2. Token-Based Authentication / OAuth2 client-credentials (p.116):
      el client_id/client_secret del grupo se cambia por un token Bearer
      con caducidad. El token:
        - vive SOLO en la memoria del servidor (nunca va al navegador),
        - se renueva automáticamente 30 s antes de caducar,
        - no aparece nunca en los logs.
   3. allow_redirects=False: si alguien manipulara una redirección, la
      cabecera Authorization no se reenviaría a otro servidor.
   4. Timeouts en TODAS las llamadas (evita que un banco lento bloquee la app).
   5. Validación de respuestas con modelos (p.110 "entradas y respuestas").
   6. Los IDs se tipan como UUID: imposible inyectar rutas ("../admin").
   7. Errores traducidos a excepciones propias (mkd/exceptions.py).
   8. Registro de cada llamada con su x-request-id (p.130 Auditoría).

 RA: PPS RA2/RA3 (clase con estado, encapsulación, excepciones),
     RA6 (integración segura de servicios web)
=============================================================================
"""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable, TypeVar
from uuid import UUID

import requests
from pydantic import BaseModel, ValidationError

from .exceptions import (
    MKDAuthenticationError,
    MKDConfigurationError,
    MKDConflictError,
    MKDError,
    MKDNotFoundError,
    MKDPermissionError,
    MKDRateLimitError,
    MKDUnavailableError,
    MKDValidationError,
)
from .models import (
    AccessToken,
    Alert,
    AlertFilter,
    Card,
    GroupIdentity,
    PurchaseAuthorizationRequest,
    Transaction,
    TransactionFilter,
    UnblockRequest,
    VirtualCardRequest,
)

logger = logging.getLogger(__name__)

API_PREFIX = "/api/v1"
TOKEN_REFRESH_MARGIN_SECONDS = 30
USER_AGENT = "Zumberline-Finanzas/1.0"

ModelT = TypeVar("ModelT", bound=BaseModel)


@dataclass(frozen=True)
class _CachedToken:
    """Token en memoria + instante (reloj monotónico) en el que caduca."""

    value: str
    scopes: frozenset[str]
    expires_at: float

    def is_valid(self, now: float) -> bool:
        return now < self.expires_at - TOKEN_REFRESH_MARGIN_SECONDS


class MKDFintechClient:
    """Cliente thread-safe de la API pública del sandbox de MKD Fintech."""

    def __init__(
        self,
        base_url: str,
        client_id: str,
        client_secret: str,
        *,
        timeout_seconds: float = 10,
        session: requests.Session | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not base_url.startswith("https://"):
            raise MKDConfigurationError("La URL de la API de MKD debe usar HTTPS")
        self._base_url = base_url.rstrip("/")
        self._client_id = client_id
        self._client_secret = client_secret   # privado: nunca se expone ni se registra
        self._timeout = timeout_seconds
        self._session = session or requests.Session()
        self._clock = clock
        self._token: _CachedToken | None = None
        self._token_lock = threading.Lock()   # evita pedir 2 tokens a la vez

    def __repr__(self) -> str:  # nunca mostrar el secreto, ni por accidente
        return f"MKDFintechClient(base_url={self._base_url!r}, client_id={self._client_id!r})"

    @property
    def is_configured(self) -> bool:
        return bool(self._client_id and self._client_secret)

    # ------------------------------------------------------------------
    # Gestión del token (OAuth2 client credentials)
    # ------------------------------------------------------------------
    def _get_token(self) -> _CachedToken:
        with self._token_lock:
            if self._token and self._token.is_valid(self._clock()):
                return self._token
            self._token = self._issue_token()
            return self._token

    def _issue_token(self) -> _CachedToken:
        if not self.is_configured:
            raise MKDConfigurationError("Faltan MKD_CLIENT_ID / MKD_CLIENT_SECRET")
        response = self._send(
            "POST",
            "/auth/token",
            json={"client_id": self._client_id, "client_secret": self._client_secret},
            authenticated=False,
        )
        token = self._parse(AccessToken, response)
        logger.info("Token MKD emitido (scopes=%s, caduca en %ss)", token.scopes, token.expires_in)
        return _CachedToken(
            value=token.access_token,
            scopes=frozenset(token.scopes),
            expires_at=self._clock() + token.expires_in,
        )

    def invalidate_token(self) -> None:
        with self._token_lock:
            self._token = None

    def granted_scopes(self) -> frozenset[str]:
        """Scopes que el banco concede al grupo (para habilitar/ocultar funciones)."""
        return self._get_token().scopes

    # ------------------------------------------------------------------
    # Envío HTTP de bajo nivel
    # ------------------------------------------------------------------
    def _send(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        authenticated: bool = True,
        _retry_on_401: bool = True,
    ) -> Any:
        headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
        if authenticated:
            headers["Authorization"] = f"Bearer {self._get_token().value}"

        url = f"{self._base_url}{API_PREFIX}{path}"
        started = time.perf_counter()
        try:
            response = self._session.request(
                method,
                url,
                params=params,
                json=json,
                headers=headers,
                timeout=self._timeout,
                allow_redirects=False,
            )
        except requests.Timeout as exc:
            raise MKDUnavailableError(f"Timeout llamando a {method} {path}") from exc
        except requests.RequestException as exc:
            raise MKDUnavailableError(f"Error de red llamando a {method} {path}: {exc.__class__.__name__}") from exc

        request_id = response.headers.get("x-request-id")
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        logger.info("MKD %s %s -> %s (%d ms, request_id=%s)", method, path, response.status_code, elapsed_ms, request_id)

        # Token caducado/revocado en el banco: se renueva UNA vez y se reintenta.
        if response.status_code == 401 and authenticated and _retry_on_401:
            self.invalidate_token()
            return self._send(method, path, params=params, json=json, _retry_on_401=False)

        self._raise_for_status(response, method, path, request_id)
        if response.status_code == 204 or not response.content:
            return None
        try:
            return response.json()
        except ValueError as exc:
            raise MKDError(f"Respuesta no JSON en {method} {path}", request_id=request_id) from exc

    @staticmethod
    def _raise_for_status(response: requests.Response, method: str, path: str, request_id: str | None) -> None:
        status = response.status_code
        if 200 <= status < 300:
            return
        detail: Any = None
        try:
            detail = response.json().get("detail")
        except (ValueError, AttributeError):
            detail = None
        message = f"{method} {path} devolvió {status}"
        kwargs = {"status_code": status, "request_id": request_id, "details": detail}

        if 300 <= status < 400:
            raise MKDError(f"{message}: redirección no permitida", **kwargs)
        error_by_status: dict[int, type[MKDError]] = {
            400: MKDConflictError,
            401: MKDAuthenticationError,
            403: MKDPermissionError,
            404: MKDNotFoundError,
            409: MKDConflictError,
            422: MKDValidationError,
            429: MKDRateLimitError,
        }
        if status in error_by_status:
            raise error_by_status[status](message, **kwargs)
        if status >= 500:
            raise MKDUnavailableError(message, **kwargs)
        raise MKDError(message, **kwargs)

    # ------------------------------------------------------------------
    # Validación de respuestas
    # ------------------------------------------------------------------
    @staticmethod
    def _parse(model: type[ModelT], data: Any) -> ModelT:
        try:
            return model.model_validate(data)
        except ValidationError as exc:
            raise MKDError(f"Respuesta inesperada de la API ({model.__name__}): {exc.error_count()} errores") from exc

    @classmethod
    def _parse_list(cls, model: type[ModelT], data: Any) -> tuple[ModelT, ...]:
        if not isinstance(data, list):
            raise MKDError(f"Se esperaba una lista de {model.__name__}")
        return tuple(cls._parse(model, item) for item in data)

    # ==================================================================
    # OPERACIONES PÚBLICAS (una por endpoint de la API)
    # ==================================================================
    def get_identity(self) -> GroupIdentity:
        """GET /auth/me — empresa/grupo asociado a nuestras credenciales."""
        return self._parse(GroupIdentity, self._send("GET", "/auth/me"))

    # ---- Tarjetas ------------------------------------------------------
    def list_cards(self) -> tuple[Card, ...]:
        return self._parse_list(Card, self._send("GET", "/cards"))

    def get_card(self, card_id: UUID) -> Card:
        return self._parse(Card, self._send("GET", f"/cards/{_uuid(card_id)}"))

    def create_virtual_card(self, request: VirtualCardRequest) -> Card:
        return self._parse(Card, self._send("POST", "/cards/virtual", json=request.to_payload()))

    def authorize_purchase(self, card_id: UUID, request: PurchaseAuthorizationRequest) -> Transaction:
        data = self._send("POST", f"/cards/{_uuid(card_id)}/authorize", json=request.to_payload())
        return self._parse(Transaction, data)

    def revoke_card(self, card_id: UUID) -> Card:
        return self._parse(Card, self._send("POST", f"/cards/{_uuid(card_id)}/revoke"))

    def request_unblock(self, card_id: UUID, request: UnblockRequest) -> Alert:
        data = self._send("POST", f"/cards/{_uuid(card_id)}/unblock-requests", json=request.to_payload())
        return self._parse(Alert, data)

    # ---- Movimientos ---------------------------------------------------
    def list_transactions(self, filters: TransactionFilter | None = None) -> tuple[Transaction, ...]:
        params = (filters or TransactionFilter()).to_params()
        return self._parse_list(Transaction, self._send("GET", "/transactions", params=params))

    def get_transaction(self, transaction_id: UUID) -> Transaction:
        return self._parse(Transaction, self._send("GET", f"/transactions/{_uuid(transaction_id)}"))

    # ---- Alertas -------------------------------------------------------
    def list_alerts(self, filters: AlertFilter | None = None) -> tuple[Alert, ...]:
        params = (filters or AlertFilter()).to_params()
        return self._parse_list(Alert, self._send("GET", "/alerts", params=params))

    def get_alert(self, alert_id: UUID) -> Alert:
        return self._parse(Alert, self._send("GET", f"/alerts/{_uuid(alert_id)}"))

    def acknowledge_alert(self, alert_id: UUID) -> Alert:
        return self._parse(Alert, self._send("POST", f"/alerts/{_uuid(alert_id)}/acknowledge"))


def _uuid(value: UUID | str) -> str:
    """Normaliza un identificador a UUID canónico. Rechaza cualquier otra cosa."""
    try:
        return str(value if isinstance(value, UUID) else UUID(str(value)))
    except ValueError as exc:
        raise MKDNotFoundError("Identificador no válido") from exc


def iter_all_pages(fetch: Callable[[int, int], Iterable[ModelT]], page_size: int = 200, max_items: int = 2000) -> list[ModelT]:
    """
    Recorre todas las páginas de un listado (limit/offset) con un tope de
    seguridad `max_items` para no descargar volúmenes ilimitados.
    """
    items: list[ModelT] = []
    offset = 0
    while len(items) < max_items:
        page = list(fetch(page_size, offset))
        items.extend(page)
        if len(page) < page_size:
            break
        offset += page_size
    return items[:max_items]
