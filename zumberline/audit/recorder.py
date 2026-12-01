"""
=============================================================================
 zumberline/audit/recorder.py — ATAJO PARA REGISTRAR EVENTOS DESDE LAS VISTAS
-----------------------------------------------------------------------------
 record_event(acción, resultado, target=..., **detalles)
   Añade automáticamente: usuario actual, IP, navegador, método, ruta y el
   identificador de petición (X-Request-ID) para poder correlacionar el
   registro de auditoría con los logs técnicos.

 Si la auditoría falla NO se oculta el error: se registra como CRÍTICO en el
 log del servidor (OWASP 2025 A09 / A10: no tragarse errores en silencio).
=============================================================================
"""
from __future__ import annotations

import logging
import sqlite3
from typing import Any

from flask import g, has_request_context, request

from ..extensions import get_container
from .audit_log import AuditAction, AuditOutcome

logger = logging.getLogger(__name__)

MAX_USER_AGENT = 200


def record_event(action: AuditAction, outcome: AuditOutcome = AuditOutcome.SUCCESS, *,
                 target: str | None = None, actor: str | None = None, **details: Any) -> None:
    context: dict[str, Any] = {}
    if has_request_context():
        user = g.get("user")
        actor = actor or (user.username if user else None)
        context = {
            "ip": request.remote_addr,
            "user_agent": (request.user_agent.string or "")[:MAX_USER_AGENT],
            "method": request.method,
            "path": request.path,
            "request_id": g.get("request_id"),
        }
    context.update(details)
    try:
        get_container().audit.record(actor or "anónimo", action, outcome, target, context)
    except (sqlite3.Error, OSError):
        logger.critical("No se pudo escribir el evento de auditoría %s", action.value, exc_info=True)
