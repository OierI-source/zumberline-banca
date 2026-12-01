"""
=============================================================================
 zumberline/services/transaction_service.py — MOVIMIENTOS
-----------------------------------------------------------------------------
 * search(): consulta paginada con filtros (estado, riesgo, fechas).
 * get():    detalle de un movimiento.
 * export(): CSV firmado (solo roles con transactions:export), con un tope
             de EXPORT_MAX_ROWS filas para no permitir descargas masivas.
=============================================================================
"""
from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from ..audit.audit_log import AuditAction, AuditOutcome
from ..audit.recorder import record_event
from ..auth.user import AuthenticatedUser
from ..crypto.signing import ReportSigner
from ..mkd.client import MKDFintechClient, iter_all_pages
from ..mkd.models import Transaction, TransactionFilter
from ..security.rbac import Permission
from .base import BaseService
from .reports import SignedReport, build_csv, package_signed_report

EXPORT_MAX_ROWS = 2000
EXPORT_HEADERS = (
    "fecha", "importe", "moneda", "comercio", "pais", "mcc",
    "estado", "nivel_riesgo", "puntuacion_riesgo", "alertas_riesgo", "tarjeta_id", "movimiento_id",
)


@dataclass(frozen=True)
class TransactionPage:
    items: tuple[Transaction, ...]
    filters: TransactionFilter
    has_next: bool

    @property
    def has_previous(self) -> bool:
        return self.filters.offset > 0


class TransactionService(BaseService):
    def __init__(self, client: MKDFintechClient, signer: ReportSigner) -> None:
        super().__init__(client)
        self._signer = signer

    def search(self, user: AuthenticatedUser, filters: TransactionFilter) -> TransactionPage:
        self._authorize(user, Permission.TRANSACTIONS_VIEW)
        # Se pide 1 elemento extra para saber si existe página siguiente
        probe = filters.model_copy(update={"limit": filters.limit + 1})
        items = self._client.list_transactions(probe)
        return TransactionPage(items=items[: filters.limit], filters=filters, has_next=len(items) > filters.limit)

    def get(self, user: AuthenticatedUser, transaction_id: UUID) -> Transaction:
        self._authorize(user, Permission.TRANSACTIONS_VIEW)
        return self._client.get_transaction(transaction_id)

    def export(self, user: AuthenticatedUser, filters: TransactionFilter) -> SignedReport:
        self._authorize(user, Permission.TRANSACTIONS_EXPORT)

        def fetch(limit: int, offset: int) -> tuple[Transaction, ...]:
            page = filters.model_copy(update={"limit": limit, "offset": offset})
            return self._client.list_transactions(page)

        transactions = iter_all_pages(fetch, max_items=EXPORT_MAX_ROWS)
        rows = (
            (
                tx.created_at.isoformat(), f"{tx.amount:.2f}", tx.currency, tx.merchant_name,
                tx.merchant_country, tx.mcc, tx.status, tx.risk_level, tx.risk_score,
                ",".join(tx.risk_flags), tx.card_id, tx.id,
            )
            for tx in transactions
        )
        report = package_signed_report("movimientos", build_csv(EXPORT_HEADERS, rows), self._signer)
        record_event(AuditAction.TRANSACTIONS_EXPORT, AuditOutcome.SUCCESS, rows=len(transactions),
                     filters=filters.to_params(), file=report.filename)
        return report
