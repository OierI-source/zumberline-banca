"""
=============================================================================
 zumberline/web/dashboard.py — PANEL PRINCIPAL ( / )
-----------------------------------------------------------------------------
 Muestra un resumen adaptado al rol: cada bloque aparece solo si el usuario
 tiene permiso. El auditor no ve datos financieros: se le redirige al
 registro de auditoría.
=============================================================================
"""
from __future__ import annotations

from typing import Any

from flask import Blueprint, abort, g, jsonify, redirect, render_template, url_for

from ..auth.session import login_required
from ..extensions import get_container
from ..security.rbac import Permission

bp = Blueprint("dashboard", __name__)


@bp.get("/")
@login_required
def index() -> Any:
    user = g.user
    if not user.can(Permission.DASHBOARD_VIEW):
        if user.can(Permission.AUDIT_VIEW):
            return redirect(url_for("audit.index"))
        abort(403)
    data = get_container().dashboard.overview(user)
    return render_template("dashboard/index.html", data=data)


@bp.get("/salud")
def health() -> Any:
    """Comprobación de vida para el balanceador/Docker. No revela versión ni detalles."""
    return jsonify(status="ok")
