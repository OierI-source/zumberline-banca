"""
=============================================================================
 zumberline/services/base.py — BASE DE LA CAPA DE NEGOCIO
-----------------------------------------------------------------------------
 ARQUITECTURA EN CAPAS
   web/ (vistas HTTP)  ->  services/ (reglas de negocio)  ->  mkd/ (API banco)

 Cada servicio hereda de BaseService y, ANTES de llamar al banco, aplica
 la "doble barrera" de autorización:
   1. ¿El USUARIO tiene el permiso? (rol -> security/rbac.py)
   2. ¿El BANCO concede ese scope al token del grupo?
 Aunque la vista ya esté protegida con @require_permission, se vuelve a
 comprobar aquí (defensa en profundidad: si mañana alguien añade una vista
 nueva y olvida el decorador, la operación sigue protegida).

 RA: PPS RA2/RA3 (herencia, encapsulación), Bastionado RA4
=============================================================================
"""
from __future__ import annotations

import logging
from typing import Callable, TypeVar

from ..audit.audit_log import AuditAction, AuditOutcome
from ..audit.recorder import record_event
from ..auth.user import AuthenticatedUser
from ..mkd.client import MKDFintechClient
from ..mkd.exceptions import MKDError
from ..security.rbac import PERMISSION_SCOPES, Permission

logger = logging.getLogger(__name__)
ResultT = TypeVar("ResultT")


class ServiceError(Exception):
    """Error de negocio con mensaje apto para mostrar al usuario."""

    def __init__(self, user_message: str) -> None:
        super().__init__(user_message)
        self.user_message = user_message


class AuthorizationError(ServiceError):
    def __init__(self, permission: Permission) -> None:
        super().__init__("No tienes permiso para realizar esta operación.")
        self.permission = permission


class FeatureUnavailableError(ServiceError):
    def __init__(self, scope: str) -> None:
        super().__init__("El banco no ha habilitado esta operación para vuestra empresa.")
        self.scope = scope


class BaseService:
    def __init__(self, client: MKDFintechClient) -> None:
        self._client = client

    def _authorize(self, user: AuthenticatedUser, permission: Permission) -> None:
        if not user.can(permission):
            record_event(AuditAction.ACCESS_DENIED, AuditOutcome.DENIED, missing=[permission.value])
            raise AuthorizationError(permission)
        scope = PERMISSION_SCOPES.get(permission)
        if scope and scope not in self._client.granted_scopes():
            raise FeatureUnavailableError(scope)

    def is_available(self, user: AuthenticatedUser, permission: Permission) -> bool:
        """Para la interfaz: ¿mostramos el botón/sección? (sin auditar ni lanzar)."""
        if not user.can(permission):
            return False
        scope = PERMISSION_SCOPES.get(permission)
        try:
            return scope is None or scope in self._client.granted_scopes()
        except MKDError:
            return False

    @staticmethod
    def _audited(action: AuditAction, operation: Callable[[], ResultT], *, target: str | None = None,
                 **details: object) -> ResultT:
        """Ejecuta una operación de escritura y la registra (éxito o fallo) en auditoría."""
        try:
            result = operation()
        except MKDError as exc:
            record_event(action, AuditOutcome.FAILURE, target=target, bank_status=exc.status_code,
                         bank_request_id=exc.request_id, **details)
            raise
        record_event(action, AuditOutcome.SUCCESS, target=target, **details)
        return result
