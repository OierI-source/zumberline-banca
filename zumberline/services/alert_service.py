"""
=============================================================================
 zumberline/services/alert_service.py — ALERTAS DE SEGURIDAD / FRAUDE
-----------------------------------------------------------------------------
 El banco genera alertas (transacciones de riesgo, solicitudes de
 desbloqueo...). Los analistas de riesgos las revisan y las CONFIRMAN.
=============================================================================
"""
from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from ..audit.audit_log import AuditAction
from ..auth.user import AuthenticatedUser
from ..mkd.models import Alert, AlertFilter
from ..security.rbac import Permission
from .base import BaseService, ServiceError


@dataclass(frozen=True)
class AlertPage:
    items: tuple[Alert, ...]
    filters: AlertFilter
    has_next: bool

    @property
    def has_previous(self) -> bool:
        return self.filters.offset > 0


class AlertService(BaseService):
    def search(self, user: AuthenticatedUser, filters: AlertFilter) -> AlertPage:
        self._authorize(user, Permission.ALERTS_VIEW)
        probe = filters.model_copy(update={"limit": filters.limit + 1})
        items = self._client.list_alerts(probe)
        return AlertPage(items=items[: filters.limit], filters=filters, has_next=len(items) > filters.limit)

    def get(self, user: AuthenticatedUser, alert_id: UUID) -> Alert:
        self._authorize(user, Permission.ALERTS_VIEW)
        return self._client.get_alert(alert_id)

    def acknowledge(self, user: AuthenticatedUser, alert_id: UUID) -> Alert:
        self._authorize(user, Permission.ALERTS_ACK)
        alert = self._client.get_alert(alert_id)
        if not alert.is_open:
            raise ServiceError("Esta alerta ya estaba confirmada o resuelta.")
        return self._audited(
            AuditAction.ALERT_ACKNOWLEDGE,
            lambda: self._client.acknowledge_alert(alert.id),
            target=str(alert.id),
            severity=alert.severity,
            alert_type=alert.type,
        )
