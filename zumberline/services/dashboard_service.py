"""
=============================================================================
 zumberline/services/dashboard_service.py — PANEL DE CONTROL
-----------------------------------------------------------------------------
 Construye los datos del panel principal. Cada bloque (tarjetas,
 movimientos, alertas) se carga SOLO si el usuario tiene permiso, y de
 forma independiente: si el banco falla en un bloque, el resto del panel
 sigue funcionando (degradación controlada, OWASP 2025 A10).
=============================================================================
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal

from ..auth.user import AuthenticatedUser
from ..mkd.exceptions import MKDError
from ..mkd.models import Alert, AlertFilter, GroupIdentity, Transaction, TransactionFilter
from ..security.rbac import Permission
from .base import BaseService
from .card_service import CardPortfolio

logger = logging.getLogger(__name__)

CHART_DAYS = 14
RECENT_TRANSACTIONS = 6
DASHBOARD_TX_WINDOW = 300
OPEN_ALERTS_SHOWN = 5
DECLINED_STATUSES = frozenset({"DECLINED", "REJECTED", "BLOCKED", "FAILED", "REVERSED"})
RISK_ORDER = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


@dataclass(frozen=True)
class DayBar:
    day: date
    amount: Decimal
    height: int          # 0-100, altura relativa de la barra del gráfico


@dataclass(frozen=True)
class RiskSlice:
    level: str
    count: int
    percent: int


@dataclass(frozen=True)
class DashboardData:
    company: GroupIdentity | None = None
    portfolio: CardPortfolio | None = None
    recent_transactions: tuple[Transaction, ...] | None = None
    spending_by_day: tuple[DayBar, ...] = ()
    spending_total: Decimal = Decimal("0")
    declined_count: int = 0
    risk_distribution: tuple[RiskSlice, ...] = ()
    open_alerts: tuple[Alert, ...] | None = None
    open_alerts_count: int = 0
    errors: tuple[str, ...] = field(default_factory=tuple)


def is_declined(tx: Transaction) -> bool:
    return tx.status.upper() in DECLINED_STATUSES


def spending_chart(transactions: tuple[Transaction, ...], today: date, days: int = CHART_DAYS) -> tuple[DayBar, ...]:
    totals = {today - timedelta(days=offset): Decimal("0") for offset in range(days)}
    for tx in transactions:
        tx_day = tx.created_at.astimezone(timezone.utc).date()
        if tx_day in totals and not is_declined(tx):
            totals[tx_day] += tx.amount
    peak = max(totals.values(), default=Decimal("0"))
    return tuple(
        DayBar(day=day, amount=amount, height=int(amount * 100 / peak) if peak > 0 else 0)
        for day, amount in sorted(totals.items())
    )


def risk_distribution(transactions: tuple[Transaction, ...]) -> tuple[RiskSlice, ...]:
    counts: dict[str, int] = {}
    for tx in transactions:
        level = tx.risk_level.upper()
        counts[level] = counts.get(level, 0) + 1
    total = sum(counts.values())
    order = {level: index for index, level in enumerate(RISK_ORDER)}
    return tuple(
        RiskSlice(level=level, count=count, percent=round(count * 100 / total) if total else 0)
        for level, count in sorted(counts.items(), key=lambda item: order.get(item[0], len(order)))
    )


class DashboardService(BaseService):
    def overview(self, user: AuthenticatedUser) -> DashboardData:
        errors: list[str] = []
        sections: dict[str, object] = {}

        try:
            sections["company"] = self._client.get_identity()
        except MKDError as exc:
            errors.append(exc.user_message)

        if self.is_available(user, Permission.CARDS_VIEW):
            try:
                sections["portfolio"] = CardPortfolio(self._client.list_cards())
            except MKDError as exc:
                errors.append(f"Tarjetas: {exc.user_message}")

        if self.is_available(user, Permission.TRANSACTIONS_VIEW):
            try:
                sections.update(self._transactions_section())
            except MKDError as exc:
                errors.append(f"Movimientos: {exc.user_message}")

        if self.is_available(user, Permission.ALERTS_VIEW):
            try:
                alerts = tuple(a for a in self._client.list_alerts(AlertFilter(limit=100)) if a.is_open)
                sections["open_alerts"] = alerts[:OPEN_ALERTS_SHOWN]
                sections["open_alerts_count"] = len(alerts)
            except MKDError as exc:
                errors.append(f"Alertas: {exc.user_message}")

        return DashboardData(errors=tuple(dict.fromkeys(errors)), **sections)  # type: ignore[arg-type]

    def _transactions_section(self) -> dict[str, object]:
        since = datetime.now(timezone.utc) - timedelta(days=CHART_DAYS)
        transactions = self._client.list_transactions(TransactionFilter(limit=DASHBOARD_TX_WINDOW, date_from=since))
        ordered = tuple(sorted(transactions, key=lambda tx: tx.created_at, reverse=True))
        chart = spending_chart(ordered, datetime.now(timezone.utc).date())
        return {
            "recent_transactions": ordered[:RECENT_TRANSACTIONS],
            "spending_by_day": chart,
            "spending_total": sum((bar.amount for bar in chart), Decimal("0")),
            "declined_count": sum(1 for tx in ordered if is_declined(tx)),
            "risk_distribution": risk_distribution(ordered),
        }
