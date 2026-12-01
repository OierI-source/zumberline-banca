"""
zumberline/services — Capa de negocio (entre las vistas y la API del banco).

  base.py                 -> BaseService: doble barrera de autorización + auditoría
  card_service.py         -> tarjetas: consultar, crear, revocar, compras, desbloqueo
  transaction_service.py  -> movimientos: búsqueda paginada y exportación firmada
  alert_service.py        -> alertas de fraude: consultar y confirmar
  dashboard_service.py    -> datos del panel principal
  reports.py              -> CSV seguro + ZIP firmado (RSA-PSS)
"""
from .alert_service import AlertService
from .base import AuthorizationError, FeatureUnavailableError, ServiceError
from .card_service import AuthorizationLimitError, CardService
from .dashboard_service import DashboardService
from .transaction_service import TransactionService

__all__ = [
    "AlertService",
    "AuthorizationError",
    "AuthorizationLimitError",
    "CardService",
    "DashboardService",
    "FeatureUnavailableError",
    "ServiceError",
    "TransactionService",
]
