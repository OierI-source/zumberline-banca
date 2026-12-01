"""
tests/fakes.py — DOBLE DE PRUEBA DEL BANCO (FakeMKDClient)

Sustituye al cliente real de MKD Fintech en las pruebas (y en la demo
visual scripts/demo_server.py): devuelve datos realistas en memoria y
registra las operaciones de escritura. No hace ninguna llamada de red.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal
from uuid import UUID, uuid4

from zumberline.mkd.client import MKDFintechClient
from zumberline.mkd.exceptions import MKDNotFoundError
from zumberline.mkd.models import (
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

ALL_SCOPES = frozenset({"cards:read", "cards:write", "transactions:read", "alerts:read", "alerts:write"})
NOW = datetime.now(timezone.utc)

PRIMARY_ID = UUID("11111111-1111-4111-8111-111111111111")
VIRTUAL_ID = UUID("22222222-2222-4222-8222-222222222222")
BLOCKED_ID = UUID("33333333-3333-4333-8333-333333333333")
ALERT_ID = UUID("44444444-4444-4444-8444-444444444444")

MERCHANTS = [
    ("Amazon Business", "5999", "ES"), ("Renfe Viajeros", "4111", "ES"), ("Iberia", "4511", "ES"),
    ("Microsoft Ireland", "7372", "IE"), ("Restaurante Arrantzale", "5812", "ES"),
    ("MediaMarkt", "5732", "ES"), ("Hotel Ercilla", "7011", "ES"), ("Movistar", "4814", "ES"),
]


def _card(card_id: UUID, *, card_type: str, status: str, pan: str, limit: str, available: str,
          single_use: bool = False, mcc: str | None = None) -> Card:
    return Card(
        id=card_id, type=card_type, status=status, masked_pan=pan,
        credit_limit=Decimal(limit), available_limit=Decimal(available), is_single_use=single_use,
        allowed_mcc=mcc, merchant_restriction=None, last_used_at=NOW - timedelta(hours=5),
        expires_at=NOW + timedelta(days=700), created_at=NOW - timedelta(days=90), updated_at=NOW,
    )


def _transactions() -> list[Transaction]:
    items = []
    for index in range(24):
        name, mcc, country = MERCHANTS[index % len(MERCHANTS)]
        risk = ("LOW", "LOW", "MEDIUM", "HIGH")[index % 4]
        items.append(Transaction(
            id=uuid4(), card_id=PRIMARY_ID if index % 3 else VIRTUAL_ID,
            amount=Decimal(str(35 + (index * 47) % 900)) + Decimal("0.90"), currency="EUR",
            merchant_name=name, merchant_country=country, mcc=mcc,
            status="DECLINED" if risk == "HIGH" and index % 8 == 3 else "APPROVED",
            risk_score={"LOW": 12, "MEDIUM": 48, "HIGH": 86}[risk], risk_level=risk,
            risk_flags=("velocity", "new_merchant") if risk == "HIGH" else (),
            created_by="group", created_at=NOW - timedelta(hours=index * 13), settled_at=None,
        ))
    return items


class FakeMKDClient(MKDFintechClient):
    def __init__(self, scopes: frozenset[str] = ALL_SCOPES) -> None:
        super().__init__("https://mkd.test", "fake-id", "fake-secret")
        self.scopes = scopes
        self.calls: list[tuple[str, object]] = []
        self.cards: dict[UUID, Card] = {
            PRIMARY_ID: _card(PRIMARY_ID, card_type="PRIMARY", status="ACTIVE", pan="**** **** **** 4821",
                              limit="25000.00", available="18350.40"),
            VIRTUAL_ID: _card(VIRTUAL_ID, card_type="VIRTUAL", status="ACTIVE", pan="**** **** **** 7310",
                              limit="800.00", available="512.10", mcc="7372"),
            BLOCKED_ID: _card(BLOCKED_ID, card_type="VIRTUAL", status="BLOCKED", pan="**** **** **** 9902",
                              limit="300.00", available="300.00", single_use=True),
        }
        self.transactions = _transactions()
        self.alerts: dict[UUID, Alert] = {
            ALERT_ID: Alert(
                id=ALERT_ID, transaction_id=self.transactions[3].id, type="HIGH_RISK_TRANSACTION",
                severity="HIGH", status="OPEN", title="Operación de alto riesgo detectada",
                description="Varias compras en poco tiempo en un comercio nuevo.",
                recommended_action="Revisar la operación y revocar la tarjeta si no es reconocida.",
                created_at=NOW - timedelta(hours=2),
            ),
        }

    # ---- identidad / scopes ----
    def granted_scopes(self) -> frozenset[str]:
        return self.scopes

    def get_identity(self) -> GroupIdentity:
        return GroupIdentity(group_id=uuid4(), code="ZL", name="Zumberline",
                             company_name="Zumberline Industrial S.L.", scopes=tuple(self.scopes))

    # ---- tarjetas ----
    def list_cards(self) -> tuple[Card, ...]:
        return tuple(self.cards.values())

    def get_card(self, card_id: UUID) -> Card:
        if card_id not in self.cards:
            raise MKDNotFoundError("no existe", status_code=404)
        return self.cards[card_id]

    def create_virtual_card(self, request: VirtualCardRequest) -> Card:
        self.calls.append(("create", request))
        card = _card(uuid4(), card_type="VIRTUAL", status="ACTIVE", pan="**** **** **** 5555",
                     limit=str(request.limit), available=str(request.limit),
                     single_use=request.usage_type.value == "SINGLE_USE", mcc=request.allowed_mcc)
        self.cards[card.id] = card
        return card

    def revoke_card(self, card_id: UUID) -> Card:
        self.calls.append(("revoke", card_id))
        self.cards[card_id] = self.get_card(card_id).model_copy(update={"status": "REVOKED"})
        return self.cards[card_id]

    def authorize_purchase(self, card_id: UUID, request: PurchaseAuthorizationRequest) -> Transaction:
        self.calls.append(("purchase", request))
        tx = self.transactions[0].model_copy(update={"id": uuid4(), "card_id": card_id, "amount": request.amount,
                                                     "merchant_name": request.merchant_name})
        self.transactions.insert(0, tx)
        return tx

    def request_unblock(self, card_id: UUID, request: UnblockRequest) -> Alert:
        self.calls.append(("unblock", request))
        return next(iter(self.alerts.values())).model_copy(update={"id": uuid4(), "type": "UNBLOCK_REQUEST"})

    # ---- movimientos ----
    def list_transactions(self, filters: TransactionFilter | None = None) -> tuple[Transaction, ...]:
        filters = filters or TransactionFilter()
        items = [t for t in self.transactions
                 if (not filters.status or t.status == filters.status)
                 and (not filters.risk_level or t.risk_level == filters.risk_level)]
        return tuple(items[filters.offset: filters.offset + filters.limit])

    def get_transaction(self, transaction_id: UUID) -> Transaction:
        for tx in self.transactions:
            if tx.id == transaction_id:
                return tx
        raise MKDNotFoundError("no existe", status_code=404)

    # ---- alertas ----
    def list_alerts(self, filters: AlertFilter | None = None) -> tuple[Alert, ...]:
        return tuple(self.alerts.values())

    def get_alert(self, alert_id: UUID) -> Alert:
        if alert_id not in self.alerts:
            raise MKDNotFoundError("no existe", status_code=404)
        return self.alerts[alert_id]

    def acknowledge_alert(self, alert_id: UUID) -> Alert:
        self.calls.append(("ack", alert_id))
        self.alerts[alert_id] = self.get_alert(alert_id).model_copy(update={"status": "ACKNOWLEDGED"})
        return self.alerts[alert_id]
