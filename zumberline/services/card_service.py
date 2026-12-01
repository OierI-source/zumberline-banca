"""
=============================================================================
 zumberline/services/card_service.py — GESTIÓN DE TARJETAS
-----------------------------------------------------------------------------
 OPERACIONES (API MKD Fintech)
   * Consultar tarjetas (principal y virtuales) .......... cards:read
   * Crear tarjeta virtual permanente o de UN SOLO USO .... cards:write
   * Revocar tarjeta virtual ............................... cards:write
   * Simular compra (autorizar transacción) ................ cards:write
   * Solicitar desbloqueo de una tarjeta bloqueada ......... cards:write

 REGLAS DE NEGOCIO PROPIAS (nivel de autorización)
   * Cada rol tiene un importe máximo para crear tarjetas
     (OPERATOR 1.000 €, ADMIN 5.000 €) -> security/rbac.py ROLE_CARD_LIMITS.
   * Solo se revocan / usan para compras las tarjetas VIRTUALES; la
     principal no se puede revocar desde la app.
   * No se opera con tarjetas revocadas.
   * Toda operación de escritura queda AUDITADA (éxito o fallo).
=============================================================================
"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from uuid import UUID

from ..audit.audit_log import AuditAction
from ..auth.user import AuthenticatedUser
from ..mkd.models import Alert, Card, PurchaseAuthorizationRequest, Transaction, TransactionFilter, UnblockRequest, VirtualCardRequest
from ..security.rbac import Permission
from .base import BaseService, ServiceError

CARD_TRANSACTIONS_WINDOW = 500   # movimientos recientes revisados para el detalle de tarjeta


class AuthorizationLimitError(ServiceError):
    def __init__(self, limit: Decimal) -> None:
        spanish = f"{limit:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")
        super().__init__(f"Tu nivel de autorización permite crear tarjetas de hasta {spanish} €.")
        self.limit = limit


@dataclass(frozen=True)
class CardPortfolio:
    """Resumen de la cartera de tarjetas del grupo."""

    cards: tuple[Card, ...]

    @property
    def primary(self) -> tuple[Card, ...]:
        return tuple(c for c in self.cards if not c.is_virtual)

    @property
    def virtual(self) -> tuple[Card, ...]:
        return tuple(c for c in self.cards if c.is_virtual)

    @property
    def total_limit(self) -> Decimal:
        return sum((c.credit_limit for c in self.primary), Decimal("0"))

    @property
    def total_available(self) -> Decimal:
        return sum((c.available_limit for c in self.primary), Decimal("0"))

    @property
    def active_virtual_count(self) -> int:
        return sum(1 for c in self.virtual if c.is_active)

    @property
    def blocked_count(self) -> int:
        return sum(1 for c in self.cards if c.is_blocked)


class CardService(BaseService):
    # ---- Lectura -------------------------------------------------------
    def portfolio(self, user: AuthenticatedUser) -> CardPortfolio:
        self._authorize(user, Permission.CARDS_VIEW)
        cards = sorted(self._client.list_cards(), key=lambda c: (c.is_virtual, c.created_at))
        return CardPortfolio(tuple(cards))

    def get_card(self, user: AuthenticatedUser, card_id: UUID) -> Card:
        self._authorize(user, Permission.CARDS_VIEW)
        return self._client.get_card(card_id)

    def card_transactions(self, user: AuthenticatedUser, card_id: UUID) -> tuple[Transaction, ...]:
        """La API no filtra por tarjeta: se filtran los movimientos recientes."""
        self._authorize(user, Permission.TRANSACTIONS_VIEW)
        recent = self._client.list_transactions(TransactionFilter(limit=CARD_TRANSACTIONS_WINDOW))
        return tuple(tx for tx in recent if tx.card_id == card_id)

    # ---- Escritura -----------------------------------------------------
    def create_virtual_card(self, user: AuthenticatedUser, request: VirtualCardRequest) -> Card:
        self._authorize(user, Permission.CARDS_CREATE)
        if request.limit > user.max_card_limit:
            raise AuthorizationLimitError(user.max_card_limit)
        return self._audited(
            AuditAction.CARD_CREATE,
            lambda: self._client.create_virtual_card(request),
            usage_type=request.usage_type.value,
            limit=str(request.limit),
            expires_in_days=request.expires_in_days,
        )

    def revoke_card(self, user: AuthenticatedUser, card_id: UUID) -> Card:
        self._authorize(user, Permission.CARDS_REVOKE)
        card = self._require_operable_virtual(card_id)
        return self._audited(
            AuditAction.CARD_REVOKE,
            lambda: self._client.revoke_card(card.id),
            target=str(card.id),
            masked_pan=card.masked_pan,
        )

    def authorize_purchase(self, user: AuthenticatedUser, card_id: UUID,
                           request: PurchaseAuthorizationRequest) -> Transaction:
        self._authorize(user, Permission.CARDS_AUTHORIZE)
        card = self._require_operable_virtual(card_id)
        return self._audited(
            AuditAction.CARD_PURCHASE,
            lambda: self._client.authorize_purchase(card.id, request),
            target=str(card.id),
            amount=str(request.amount),
            merchant=request.merchant_name,
            mcc=request.mcc,
        )

    def request_unblock(self, user: AuthenticatedUser, card_id: UUID, request: UnblockRequest) -> Alert:
        self._authorize(user, Permission.CARDS_UNBLOCK)
        card = self._client.get_card(card_id)
        if not card.is_blocked:
            raise ServiceError("Solo se puede solicitar el desbloqueo de una tarjeta bloqueada.")
        return self._audited(
            AuditAction.CARD_UNBLOCK_REQUEST,
            lambda: self._client.request_unblock(card.id, request),
            target=str(card.id),
        )

    def _require_operable_virtual(self, card_id: UUID) -> Card:
        card = self._client.get_card(card_id)
        if not card.is_virtual:
            raise ServiceError("Esta operación solo está permitida con tarjetas virtuales.")
        if card.status.upper() in {"REVOKED", "CANCELLED", "EXPIRED"}:
            raise ServiceError("La tarjeta ya no está operativa.")
        return card
