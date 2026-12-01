"""
=============================================================================
 zumberline/web/presenters.py — FORMATO DE DATOS PARA LA INTERFAZ
-----------------------------------------------------------------------------
 Filtros de plantilla (Jinja) para mostrar los datos "a la española":
   {{ importe|eur }}        -> 1.234,56 €
   {{ fecha|fecha }}        -> 18/11/2026 10:05  (hora de Madrid)
   {{ estado|status_label }} / {{ estado|tone }} -> texto y color de la etiqueta

 SEGURIDAD: todos los filtros devuelven texto plano; Jinja lo ESCAPA
 automáticamente (autoescape) -> un comercio llamado "<script>" se muestra
 como texto, no se ejecuta (XSS, OWASP 2025 A05).
=============================================================================
"""
from __future__ import annotations

from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
from zoneinfo import ZoneInfo

from flask import Flask

LOCAL_TZ = ZoneInfo("Europe/Madrid")
MONTHS = ("ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic")

STATUS_LABELS = {
    "APPROVED": "Aprobada", "SETTLED": "Liquidada", "PENDING": "Pendiente",
    "DECLINED": "Denegada", "REJECTED": "Rechazada", "FLAGGED": "En revisión",
}
CARD_STATUS_LABELS = {
    "ACTIVE": "Activa", "BLOCKED": "Bloqueada", "REVOKED": "Revocada",
    "EXPIRED": "Caducada", "USED": "Usada", "CANCELLED": "Cancelada",
}
ALERT_STATUS_LABELS = {
    "OPEN": "Abierta", "NEW": "Nueva", "ACKNOWLEDGED": "Confirmada", "RESOLVED": "Resuelta", "CLOSED": "Cerrada",
}
RISK_LABELS = {"LOW": "Bajo", "MEDIUM": "Medio", "HIGH": "Alto", "CRITICAL": "Crítico"}
SEVERITY_LABELS = {"LOW": "Baja", "MEDIUM": "Media", "HIGH": "Alta", "CRITICAL": "Crítica"}
OUTCOME_LABELS = {"SUCCESS": "Correcto", "FAILURE": "Fallido", "DENIED": "Denegado"}
MCC_LABELS = {
    "5411": "Supermercados", "5812": "Restaurantes", "5814": "Comida rápida",
    "4111": "Transporte", "4511": "Aerolíneas", "7011": "Hoteles",
    "5732": "Electrónica", "5045": "Equipos informáticos", "7372": "Software y servicios IT",
    "4814": "Telecomunicaciones", "5942": "Librerías", "5999": "Comercios varios",
    "6011": "Retirada de efectivo", "7995": "Apuestas y juegos",
}

_TONES = {
    # verde
    "ACTIVE": "success", "APPROVED": "success", "SETTLED": "success", "LOW": "success",
    "SUCCESS": "success", "RESOLVED": "success", "ACKNOWLEDGED": "neutral", "CLOSED": "neutral",
    # ámbar
    "PENDING": "warning", "MEDIUM": "warning", "FLAGGED": "warning", "USED": "neutral",
    # rojo
    "BLOCKED": "danger", "DECLINED": "danger", "REJECTED": "danger", "HIGH": "danger",
    "CRITICAL": "danger", "FAILURE": "danger", "DENIED": "danger", "OPEN": "danger", "NEW": "danger",
    "REVOKED": "neutral", "EXPIRED": "neutral", "CANCELLED": "neutral",
}


def eur(value: object, currency: str = "EUR") -> str:
    try:
        amount = Decimal(str(value))
    except (InvalidOperation, ValueError):
        return "—"
    text = f"{amount:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")
    symbol = "€" if currency.upper() == "EUR" else currency.upper()
    return f"{text} {symbol}"


def _to_local(value: datetime) -> datetime:
    aware = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return aware.astimezone(LOCAL_TZ)


def fecha(value: datetime | None) -> str:
    return _to_local(value).strftime("%d/%m/%Y %H:%M") if value else "—"


def fecha_corta(value: datetime | date | None) -> str:
    if value is None:
        return "—"
    day = _to_local(value).date() if isinstance(value, datetime) else value
    return f"{day.day} {MONTHS[day.month - 1]}"


def _label(mapping: dict[str, str], value: object) -> str:
    key = str(value or "").upper()
    return mapping.get(key, key.replace("_", " ").capitalize() or "—")


def tone(value: object) -> str:
    return _TONES.get(str(value or "").upper(), "neutral")


def register_template_filters(app: Flask) -> None:
    app.add_template_filter(eur, "eur")
    app.add_template_filter(fecha, "fecha")
    app.add_template_filter(fecha_corta, "fecha_corta")
    app.add_template_filter(tone, "tone")
    app.add_template_filter(lambda v: _label(STATUS_LABELS, v), "status_label")
    app.add_template_filter(lambda v: _label(CARD_STATUS_LABELS, v), "card_status_label")
    app.add_template_filter(lambda v: _label(ALERT_STATUS_LABELS, v), "alert_status_label")
    app.add_template_filter(lambda v: _label(RISK_LABELS, v), "risk_label")
    app.add_template_filter(lambda v: _label(SEVERITY_LABELS, v), "severity_label")
    app.add_template_filter(lambda v: _label(OUTCOME_LABELS, v), "outcome_label")
    app.add_template_filter(lambda v: MCC_LABELS.get(str(v), f"MCC {v}"), "mcc_label")
