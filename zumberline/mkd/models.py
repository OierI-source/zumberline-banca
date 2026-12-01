"""
=============================================================================
 zumberline/mkd/models.py — MODELOS DE DATOS DE LA API MKD FINTECH
-----------------------------------------------------------------------------
 QUÉ HACE
   Define, como clases inmutables (pydantic, frozen=True):
     * Modelos de RESPUESTA: GroupIdentity, Card, Transaction, Alert
       (copiados del contrato OpenAPI: /api/v1/openapi.json).
     * Modelos de PETICIÓN: VirtualCardRequest, PurchaseAuthorizationRequest,
       UnblockRequest, TransactionFilter, AlertFilter.

 POR QUÉ (teoría Web Services Seguridad p.110 y p.117)
   "Validación de datos: asegurar que las ENTRADAS y RESPUESTAS estén bien
    definidas" y "validación estricta del formato JSON".
   -> Validamos lo que enviamos (antes de llamar a la API) y lo que
      recibimos (si la API devolviera algo inesperado, se rechaza).
   -> Los importes se manejan con Decimal (nunca float) para no perder
      céntimos por redondeo: requisito básico en software financiero.

 RA: PPS RA2/RA3 (clases, herencia, propiedades, enumeraciones), RA6
=============================================================================
"""
from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from enum import Enum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

# Límites fijados por el contrato de la API (SandboxVirtualCardCreate)
MAX_CARD_LIMIT = Decimal("5000")
MAX_EXPIRY_DAYS = 1095
MAX_PAGE_SIZE = 500


class Scope(str, Enum):
    """Permisos (scopes) que la API concede al token de NUESTRO grupo."""

    CARDS_READ = "cards:read"
    CARDS_WRITE = "cards:write"
    TRANSACTIONS_READ = "transactions:read"
    ALERTS_READ = "alerts:read"
    ALERTS_WRITE = "alerts:write"


class UsageType(str, Enum):
    """Tipo de tarjeta virtual: de un solo uso o permanente (varios usos)."""

    SINGLE_USE = "SINGLE_USE"
    PERMANENT = "PERMANENT"


# ---------------------------------------------------------------------------
# Clase base: inmutable e ignora campos desconocidos (compatibilidad futura)
# ---------------------------------------------------------------------------
class _ApiModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")


# ===========================================================================
# MODELOS DE RESPUESTA (lo que devuelve la API)
# ===========================================================================
class GroupIdentity(_ApiModel):
    """GET /api/v1/auth/me — identidad del grupo (empresa) autenticado."""

    group_id: UUID
    code: str
    name: str
    company_name: str
    scopes: tuple[str, ...]


class Card(_ApiModel):
    """Tarjeta principal o virtual (SandboxCardRead)."""

    id: UUID
    type: str
    status: str
    masked_pan: str                    # La API SOLO devuelve el PAN enmascarado
    credit_limit: Decimal
    available_limit: Decimal
    is_single_use: bool = False
    allowed_mcc: str | None = None
    merchant_restriction: str | None = None
    last_used_at: datetime | None = None
    expires_at: datetime
    created_at: datetime
    updated_at: datetime

    @property
    def is_virtual(self) -> bool:
        return "VIRTUAL" in self.type.upper()

    @property
    def is_active(self) -> bool:
        return self.status.upper() == "ACTIVE"

    @property
    def is_blocked(self) -> bool:
        return self.status.upper() == "BLOCKED"

    @property
    def used_amount(self) -> Decimal:
        return max(self.credit_limit - self.available_limit, Decimal("0"))

    @property
    def usage_percent(self) -> int:
        """Porcentaje del límite consumido (0-100), para las barras de progreso."""
        if self.credit_limit <= 0:
            return 0
        return min(100, int(self.used_amount * 100 / self.credit_limit))

    @property
    def last4(self) -> str:
        digits = [c for c in self.masked_pan if c.isdigit()]
        return "".join(digits[-4:]) if len(digits) >= 4 else "••••"


class Transaction(_ApiModel):
    """Movimiento de una tarjeta (SandboxTransactionRead)."""

    id: UUID
    card_id: UUID
    amount: Decimal
    currency: str
    merchant_name: str
    merchant_country: str
    mcc: str
    status: str
    risk_score: int
    risk_level: str
    risk_flags: tuple[str, ...] = ()
    created_by: str
    scenario_run_id: UUID | None = None
    created_at: datetime
    settled_at: datetime | None = None


class Alert(_ApiModel):
    """Alerta de seguridad/fraude generada por el banco (SandboxAlertRead)."""

    id: UUID
    transaction_id: UUID | None = None
    type: str
    severity: str
    status: str
    title: str
    description: str
    recommended_action: str | None = None
    scenario_run_id: UUID | None = None
    created_at: datetime
    resolved_at: datetime | None = None

    @property
    def is_open(self) -> bool:
        return self.status.upper() not in {"ACKNOWLEDGED", "RESOLVED", "CLOSED"}


class AccessToken(_ApiModel):
    """POST /api/v1/auth/token — token bearer con sus scopes."""

    access_token: str = Field(repr=False)  # repr=False: nunca aparece en logs
    token_type: str = "bearer"
    expires_in: int
    scopes: tuple[str, ...]


# ===========================================================================
# MODELOS DE PETICIÓN (lo que enviamos a la API) — validación de ENTRADA
# ===========================================================================
def _decimal_to_api(value: Decimal) -> str:
    """La API acepta importes como texto: así no se pierde precisión."""
    return format(value.quantize(Decimal("0.01")), "f")


class VirtualCardRequest(_ApiModel):
    """POST /api/v1/cards/virtual — crear tarjeta virtual."""

    usage_type: UsageType
    limit: Decimal = Field(gt=0, le=MAX_CARD_LIMIT, decimal_places=2)
    expires_in_days: int = Field(default=30, ge=1, le=MAX_EXPIRY_DAYS)
    allowed_mcc: str | None = Field(default=None, pattern=r"^\d{4}$")
    merchant_restriction: str | None = Field(default=None, max_length=120)

    @field_validator("merchant_restriction", "allowed_mcc", mode="before")
    @classmethod
    def _empty_to_none(cls, value: Any) -> Any:
        if isinstance(value, str):
            value = value.strip()
            return value or None
        return value

    def to_payload(self) -> dict[str, Any]:
        return {
            "usage_type": self.usage_type.value,
            "limit": _decimal_to_api(self.limit),
            "expires_in_days": self.expires_in_days,
            "allowed_mcc": self.allowed_mcc,
            "merchant_restriction": self.merchant_restriction,
        }


class PurchaseAuthorizationRequest(_ApiModel):
    """POST /api/v1/cards/{id}/authorize — simular una compra."""

    amount: Decimal = Field(gt=0, le=MAX_CARD_LIMIT, decimal_places=2)
    merchant_name: str = Field(min_length=2, max_length=120)
    merchant_country: str = Field(default="ES", pattern=r"^[A-Z]{2}$")
    mcc: str = Field(pattern=r"^\d{4}$")

    @field_validator("merchant_name", mode="before")
    @classmethod
    def _strip(cls, value: Any) -> Any:
        return value.strip() if isinstance(value, str) else value

    @field_validator("merchant_country", mode="before")
    @classmethod
    def _upper(cls, value: Any) -> Any:
        return value.strip().upper() if isinstance(value, str) else value

    def to_payload(self) -> dict[str, Any]:
        return {
            "amount": _decimal_to_api(self.amount),
            "merchant_name": self.merchant_name,
            "merchant_country": self.merchant_country,
            "mcc": self.mcc,
        }


class UnblockRequest(_ApiModel):
    """POST /api/v1/cards/{id}/unblock-requests — pedir desbloqueo."""

    reason: str = Field(min_length=3, max_length=280)

    @field_validator("reason", mode="before")
    @classmethod
    def _strip(cls, value: Any) -> Any:
        return value.strip() if isinstance(value, str) else value

    def to_payload(self) -> dict[str, Any]:
        return {"reason": self.reason}


class TransactionFilter(_ApiModel):
    """Filtros de GET /api/v1/transactions (todos opcionales)."""

    status: str | None = Field(default=None, max_length=40)
    risk_level: str | None = Field(default=None, max_length=40)
    date_from: datetime | None = None
    date_to: datetime | None = None
    limit: int = Field(default=50, ge=1, le=MAX_PAGE_SIZE)
    offset: int = Field(default=0, ge=0)

    def to_params(self) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": self.limit, "offset": self.offset}
        if self.status:
            params["status"] = self.status
        if self.risk_level:
            params["risk_level"] = self.risk_level
        if self.date_from:
            params["from"] = self.date_from.isoformat()
        if self.date_to:
            params["to"] = self.date_to.isoformat()
        return params


class AlertFilter(_ApiModel):
    """Filtros de GET /api/v1/alerts (todos opcionales)."""

    status: str | None = Field(default=None, max_length=40)
    severity: str | None = Field(default=None, max_length=40)
    limit: int = Field(default=50, ge=1, le=MAX_PAGE_SIZE)
    offset: int = Field(default=0, ge=0)

    def to_params(self) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": self.limit, "offset": self.offset}
        if self.status:
            params["status"] = self.status
        if self.severity:
            params["severity"] = self.severity
        return params
