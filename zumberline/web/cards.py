"""
=============================================================================
 zumberline/web/cards.py — PANTALLAS DE TARJETAS
-----------------------------------------------------------------------------
   GET       /tarjetas                       listado (principal + virtuales)
   GET/POST  /tarjetas/nueva                 crear tarjeta virtual
   GET       /tarjetas/<id>                  detalle + movimientos de la tarjeta
   POST      /tarjetas/<id>/revocar          revocar tarjeta virtual
   GET/POST  /tarjetas/<id>/compra           simular una compra (autorización)
   POST      /tarjetas/<id>/desbloqueo       solicitar desbloqueo

 * <uuid:card_id>: Flask solo acepta UUID válidos (otra cosa -> 404).
 * Cada ruta lleva @require_permission (1ª barrera) y el servicio vuelve a
   comprobar permiso + scope del banco (2ª barrera).
 * Patrón Post/Redirect/Get: tras un POST correcto se redirige, así recargar
   la página no repite la operación (no se crean dos tarjetas).
=============================================================================
"""
from __future__ import annotations

from typing import Any
from uuid import UUID

from flask import Blueprint, flash, g, redirect, render_template, url_for
from pydantic import ValidationError

from ..auth.session import require_permission
from ..extensions import get_container
from ..mkd.exceptions import MKDError
from ..mkd.models import PurchaseAuthorizationRequest, UnblockRequest, UsageType, VirtualCardRequest
from ..security.rbac import Permission
from ..services.base import ServiceError
from .errors import flash_service_error
from .forms import ConfirmForm, PurchaseForm, UnblockForm, VirtualCardForm

bp = Blueprint("cards", __name__, url_prefix="/tarjetas")


@bp.get("")
@require_permission(Permission.CARDS_VIEW)
def index() -> Any:
    container = get_container()
    portfolio = container.cards.portfolio(g.user)
    return render_template(
        "cards/index.html",
        portfolio=portfolio,
        can_create=container.cards.is_available(g.user, Permission.CARDS_CREATE),
    )


@bp.route("/nueva", methods=["GET", "POST"])
@require_permission(Permission.CARDS_CREATE)
def create() -> Any:
    form = VirtualCardForm()
    if form.validate_on_submit():
        try:
            request_model = VirtualCardRequest(
                usage_type=UsageType(form.usage_type.data),
                limit=form.limit.data,
                expires_in_days=form.expires_in_days.data,
                allowed_mcc=form.allowed_mcc.data,
                merchant_restriction=form.merchant_restriction.data,
            )
            card = get_container().cards.create_virtual_card(g.user, request_model)
        except ValidationError:
            flash("Los datos de la tarjeta no son válidos.", "error")
        except (ServiceError, MKDError) as exc:
            flash_service_error(exc)
        else:
            flash(f"Tarjeta virtual {card.masked_pan} creada correctamente.", "success")
            return redirect(url_for("cards.detail", card_id=card.id))
    return render_template("cards/create.html", form=form, max_limit=g.user.max_card_limit)


@bp.get("/<uuid:card_id>")
@require_permission(Permission.CARDS_VIEW)
def detail(card_id: UUID) -> Any:
    container = get_container()
    card = container.cards.get_card(g.user, card_id)
    transactions = None
    if container.cards.is_available(g.user, Permission.TRANSACTIONS_VIEW):
        transactions = container.cards.card_transactions(g.user, card_id)
    return render_template(
        "cards/detail.html",
        card=card,
        transactions=transactions,
        revoke_form=ConfirmForm(),
        unblock_form=UnblockForm(),
        can_revoke=card.is_virtual and container.cards.is_available(g.user, Permission.CARDS_REVOKE),
        can_purchase=card.is_virtual and card.is_active
        and container.cards.is_available(g.user, Permission.CARDS_AUTHORIZE),
        can_unblock=card.is_blocked and container.cards.is_available(g.user, Permission.CARDS_UNBLOCK),
    )


@bp.post("/<uuid:card_id>/revocar")
@require_permission(Permission.CARDS_REVOKE)
def revoke(card_id: UUID) -> Any:
    if ConfirmForm().validate_on_submit():
        try:
            card = get_container().cards.revoke_card(g.user, card_id)
            flash(f"Tarjeta {card.masked_pan} revocada. Ya no podrá utilizarse.", "success")
        except (ServiceError, MKDError) as exc:
            flash_service_error(exc)
    return redirect(url_for("cards.detail", card_id=card_id))


@bp.route("/<uuid:card_id>/compra", methods=["GET", "POST"])
@require_permission(Permission.CARDS_AUTHORIZE)
def purchase(card_id: UUID) -> Any:
    container = get_container()
    card = container.cards.get_card(g.user, card_id)
    form = PurchaseForm()
    if form.validate_on_submit():
        try:
            request_model = PurchaseAuthorizationRequest(
                amount=form.amount.data,
                merchant_name=form.merchant_name.data,
                merchant_country=form.merchant_country.data,
                mcc=form.mcc.data,
            )
            transaction = container.cards.authorize_purchase(g.user, card_id, request_model)
        except ValidationError:
            flash("Los datos de la compra no son válidos.", "error")
        except (ServiceError, MKDError) as exc:
            flash_service_error(exc)
        else:
            category = "success" if transaction.status.upper() in {"APPROVED", "SETTLED"} else "warning"
            flash(f"Compra procesada por el banco: estado {transaction.status}.", category)
            return redirect(url_for("transactions.detail", transaction_id=transaction.id))
    return render_template("cards/purchase.html", card=card, form=form)


@bp.post("/<uuid:card_id>/desbloqueo")
@require_permission(Permission.CARDS_UNBLOCK)
def unblock(card_id: UUID) -> Any:
    form = UnblockForm()
    if form.validate_on_submit():
        try:
            get_container().cards.request_unblock(g.user, card_id, UnblockRequest(reason=form.reason.data))
            flash("Solicitud de desbloqueo enviada al banco para su revisión.", "success")
        except ValidationError:
            flash("El motivo debe tener entre 3 y 280 caracteres.", "error")
        except (ServiceError, MKDError) as exc:
            flash_service_error(exc)
    else:
        flash("Indica un motivo válido (entre 3 y 280 caracteres).", "error")
    return redirect(url_for("cards.detail", card_id=card_id))
