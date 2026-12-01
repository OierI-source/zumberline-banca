"""
=============================================================================
 zumberline/web/audit.py — REGISTRO DE AUDITORÍA (TRAZABILIDAD)
-----------------------------------------------------------------------------
   GET   /auditoria             listado filtrable + estado de integridad
   POST  /auditoria/verificar   recalcula la cadena HMAC completa
   POST  /auditoria/exportar    descarga CSV firmado (RSA-PSS)

 Solo roles AUDITOR y ADMIN. Nadie (ni el administrador) puede editar o
 borrar eventos desde la aplicación: no existe ninguna ruta para ello.
=============================================================================
"""
from __future__ import annotations

from typing import Any

from flask import Blueprint, Response, flash, g, redirect, render_template, request, url_for

from ..audit.audit_log import AuditAction, AuditOutcome
from ..audit.recorder import record_event
from ..auth.session import require_permission
from ..extensions import get_container
from ..security.rbac import Permission
from ..services.reports import build_csv, package_signed_report
from .forms import AuditFilterForm, ConfirmForm

bp = Blueprint("audit", __name__, url_prefix="/auditoria")

PAGE_SIZE = 30
EXPORT_MAX_ROWS = 5000
EXPORT_HEADERS = ("id", "fecha_utc", "usuario", "accion", "resultado", "objetivo", "ip", "detalles")


def _filters(form: AuditFilterForm) -> dict[str, str | None]:
    if not form.validate():
        return {"actor": None, "action": None, "outcome": None}
    return {
        "actor": (form.actor.data or "").strip() or None,
        "action": form.action.data or None,
        "outcome": form.outcome.data or None,
    }


@bp.get("")
@require_permission(Permission.AUDIT_VIEW)
def index() -> Any:
    audit = get_container().audit
    form = AuditFilterForm(request.args)
    filters = _filters(form)
    page_number = (form.page.data or 1) if form.validate() else 1
    events = audit.list_events(limit=PAGE_SIZE, offset=(page_number - 1) * PAGE_SIZE, **filters)
    total = audit.count(**filters)
    return render_template(
        "audit/index.html",
        form=form,
        events=events,
        total=total,
        page_number=page_number,
        has_next=page_number * PAGE_SIZE < total,
        verification=audit.verify_chain(),
        action_form=ConfirmForm(),
        can_export=g.user.can(Permission.AUDIT_EXPORT),
    )


@bp.post("/verificar")
@require_permission(Permission.AUDIT_VIEW)
def verify() -> Any:
    if ConfirmForm().validate_on_submit():
        result = get_container().audit.verify_chain()
        outcome = AuditOutcome.SUCCESS if result.ok else AuditOutcome.FAILURE
        record_event(AuditAction.AUDIT_VERIFY, outcome, checked=result.checked, broken_at=result.broken_at)
        if result.ok:
            flash(f"Integridad verificada: {result.checked} eventos sin alteraciones.", "success")
        else:
            flash(f"¡ALERTA! La cadena de auditoría está rota en el evento #{result.broken_at}.", "error")
    return redirect(url_for("audit.index"))


@bp.post("/exportar")
@require_permission(Permission.AUDIT_EXPORT)
def export() -> Any:
    if not ConfirmForm().validate_on_submit():
        return redirect(url_for("audit.index"))
    container = get_container()
    events = container.audit.list_events(limit=EXPORT_MAX_ROWS)
    rows = (
        (e.id, e.timestamp.isoformat(), e.actor, e.action, e.outcome, e.target or "",
         e.details.get("ip", ""), {k: v for k, v in e.details.items() if k not in {"ip", "user_agent"}})
        for e in events
    )
    report = package_signed_report("auditoria", build_csv(EXPORT_HEADERS, rows), container.signer)
    record_event(AuditAction.AUDIT_EXPORT, AuditOutcome.SUCCESS, rows=len(events), file=report.filename)
    return Response(
        report.content,
        mimetype="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{report.filename}"'},
    )
