"""
=============================================================================
 zumberline/web/transactions.py — PANTALLAS DE MOVIMIENTOS
-----------------------------------------------------------------------------
   GET   /movimientos              listado con filtros y paginación
   GET   /movimientos/<id>         detalle (incluye análisis de riesgo)
   POST  /movimientos/exportar     descarga ZIP con CSV firmado (CSRF)
=============================================================================
"""
from __future__ import annotations

from datetime import date, datetime, time, timedelta
from typing import Any
from uuid import UUID

from flask import Blueprint, Response, g, render_template, request

from ..auth.session import require_permission
from ..extensions import get_container
from ..mkd.models import TransactionFilter
from ..security.rbac import Permission
from .forms import ConfirmForm, TransactionFilterForm
from .presenters import LOCAL_TZ

bp = Blueprint("transactions", __name__, url_prefix="/movimientos")

PAGE_SIZE = 25


def _start_of_day(day: date | None) -> datetime | None:
    return datetime.combine(day, time.min, tzinfo=LOCAL_TZ) if day else None


def _end_of_day(day: date | None) -> datetime | None:
    return datetime.combine(day + timedelta(days=1), time.min, tzinfo=LOCAL_TZ) - timedelta(seconds=1) if day else None


def build_filter(form: TransactionFilterForm, *, page_size: int = PAGE_SIZE) -> TransactionFilter:
    """Convierte el formulario (ya validado) en el filtro de la API."""
    page = form.page.data or 1
    return TransactionFilter(
        status=form.status.data or None,
        risk_level=form.risk_level.data or None,
        date_from=_start_of_day(form.date_from.data),
        date_to=_end_of_day(form.date_to.data),
        limit=page_size,
        offset=(page - 1) * page_size,
    )


@bp.get("")
@require_permission(Permission.TRANSACTIONS_VIEW)
def index() -> Any:
    container = get_container()
    form = TransactionFilterForm(request.args)
    filters = build_filter(form) if form.validate() else TransactionFilter(limit=PAGE_SIZE)
    page = container.transactions.search(g.user, filters)
    return render_template(
        "transactions/index.html",
        form=form,
        page=page,
        page_number=(filters.offset // PAGE_SIZE) + 1,
        export_form=ConfirmForm(),
        can_export=container.transactions.is_available(g.user, Permission.TRANSACTIONS_EXPORT),
    )


@bp.get("/<uuid:transaction_id>")
@require_permission(Permission.TRANSACTIONS_VIEW)
def detail(transaction_id: UUID) -> Any:
    transaction = get_container().transactions.get(g.user, transaction_id)
    return render_template("transactions/detail.html", tx=transaction)


@bp.post("/exportar")
@require_permission(Permission.TRANSACTIONS_EXPORT)
def export() -> Any:
    if not ConfirmForm().validate_on_submit():
        return render_template("errors/error.html", status=400, title="Petición no válida",
                               message="El formulario ha caducado.", request_id=g.get("request_id")), 400
    form = TransactionFilterForm(request.form)
    filters = build_filter(form) if form.validate() else TransactionFilter()
    report = get_container().transactions.export(g.user, filters)
    return Response(
        report.content,
        mimetype="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{report.filename}"'},
    )
