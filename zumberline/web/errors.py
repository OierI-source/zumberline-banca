"""
=============================================================================
 zumberline/web/errors.py — GESTIÓN CENTRALIZADA DE ERRORES
-----------------------------------------------------------------------------
 TEORÍA (WS Seguridad p.124-125, Desarrollo seguro p.29)
   * "Mensajes de error genéricos: evitar exponer detalles sensibles".
   * "Códigos de estado HTTP adecuados (401, 403, 404, 500)".
 Al usuario se le muestra un texto amable + un código de incidencia
 (request_id). El detalle técnico (traza, respuesta del banco) solo va al
 log del servidor. En producción DEBUG está desactivado: nunca se muestra
 la traza de Python. (OWASP 2025 A10 Mishandling of Exceptional Conditions)
=============================================================================
"""
from __future__ import annotations

import logging
from typing import Any

from flask import Flask, flash, g, render_template, request
from flask_wtf.csrf import CSRFError
from werkzeug.exceptions import HTTPException

from ..audit.audit_log import AuditAction, AuditOutcome
from ..audit.recorder import record_event
from ..mkd.exceptions import MKDAuthenticationError, MKDConfigurationError, MKDError, MKDValidationError
from ..services.base import AuthorizationError, ServiceError

logger = logging.getLogger(__name__)

ERROR_TEXTS = {
    400: ("Petición no válida", "La petición no se ha podido procesar."),
    403: ("Acceso denegado", "Tu perfil no tiene permiso para acceder a esta sección."),
    404: ("Página no encontrada", "El recurso que buscas no existe o ya no está disponible."),
    405: ("Método no permitido", "Esta operación no está permitida."),
    429: ("Demasiadas peticiones", "Has realizado demasiadas peticiones. Espera un momento."),
    500: ("Error interno", "Se ha producido un error inesperado. El equipo técnico ha sido notificado."),
    503: ("Servicio no disponible", "El servicio no está disponible temporalmente."),
}


def render_error(status: int, message: str | None = None) -> tuple[str, int]:
    title, default_message = ERROR_TEXTS.get(status, ERROR_TEXTS[500])
    return render_template(
        "errors/error.html",
        status=status,
        title=title,
        message=message or default_message,
        request_id=g.get("request_id"),
    ), status


def flash_service_error(exc: Exception) -> None:
    """Muestra en pantalla un error de negocio o del banco SIN detalles internos."""
    if isinstance(exc, MKDValidationError):
        flash(exc.user_message, "error")
        for message in exc.field_messages()[:3]:
            flash(message, "error")
    elif isinstance(exc, (ServiceError, MKDError)):
        flash(exc.user_message, "error")
    else:
        flash(ERROR_TEXTS[500][1], "error")


def register_error_handlers(app: Flask) -> None:
    @app.errorhandler(CSRFError)
    def _csrf_error(exc: CSRFError) -> Any:
        logger.warning("CSRF rechazado en %s: %s", request.path, exc.description)
        return render_error(400, "El formulario ha caducado o no es válido. Recarga la página e inténtalo de nuevo.")

    @app.errorhandler(MKDError)
    def _bank_error(exc: MKDError) -> Any:
        logger.error("Error de la API MKD: %s (status=%s, request_id=%s)", exc, exc.status_code, exc.request_id)
        if isinstance(exc, (MKDAuthenticationError, MKDConfigurationError)):
            record_event(AuditAction.BANK_API_ERROR, AuditOutcome.FAILURE, bank_status=exc.status_code)
        return render_error(exc.http_status, exc.user_message)

    @app.errorhandler(ServiceError)
    def _service_error(exc: ServiceError) -> Any:
        return render_error(403 if isinstance(exc, AuthorizationError) else 400, exc.user_message)

    @app.errorhandler(HTTPException)
    def _http_error(exc: HTTPException) -> Any:
        return render_error(exc.code or 500)

    @app.errorhandler(Exception)
    def _unexpected(exc: Exception) -> Any:
        logger.exception("Error no controlado (request_id=%s)", g.get("request_id"))
        return render_error(500)
