"""
=============================================================================
 zumberline/web/alerts.py — PANTALLAS DE ALERTAS DE FRAUDE / SEGURIDAD
-----------------------------------------------------------------------------
   GET   /alertas                 listado con filtros
   GET   /alertas/<id>            detalle + acción recomendada por el banco
   POST  /alertas/<id>/confirmar  confirmar (solo analistas de riesgos/admin)
=============================================================================
"""
from __future__ import annotations

from typing import Any
from uuid import UUID

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from ..auth.session import require_permission
from ..extensions import get_container
from ..mkd.exceptions import MKDError
from ..mkd.models import AlertFilter
from ..security.rbac import Permission
from ..services.base import ServiceError
from .errors import flash_service_error
from .forms import AlertFilterForm, ConfirmForm

bp = Blueprint("alerts", __name__, url_prefix="/alertas")

PAGE_SIZE = 20


@bp.get("")
@require_permission(Permission.ALERTS_VIEW)
def index() -> Any:
    form = AlertFilterForm(request.args)
    page_number = 1
    filters = AlertFilter(limit=PAGE_SIZE)
    if form.validate():
        page_number = form.page.data or 1
        filters = AlertFilter(
            status=form.status.data or None,
            severity=form.severity.data or None,
            limit=PAGE_SIZE,
            offset=(page_number - 1) * PAGE_SIZE,
        )
    page = get_container().alerts.search(g.user, filters)
    return render_template("alerts/index.html", form=form, page=page, page_number=page_number)


@bp.get("/<uuid:alert_id>")
@require_permission(Permission.ALERTS_VIEW)
def detail(alert_id: UUID) -> Any:
    container = get_container()
    alert = container.alerts.get(g.user, alert_id)
    return render_template(
        "alerts/detail.html",
        alert=alert,
        ack_form=ConfirmForm(),
        can_ack=alert.is_open and container.alerts.is_available(g.user, Permission.ALERTS_ACK),
    )


@bp.post("/<uuid:alert_id>/confirmar")
@require_permission(Permission.ALERTS_ACK)
def acknowledge(alert_id: UUID) -> Any:
    if ConfirmForm().validate_on_submit():
        try:
            get_container().alerts.acknowledge(g.user, alert_id)
            flash("Alerta confirmada.", "success")
        except (ServiceError, MKDError) as exc:
            flash_service_error(exc)
    return redirect(url_for("alerts.detail", alert_id=alert_id))
