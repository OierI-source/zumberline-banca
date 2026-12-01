"""
=============================================================================
 zumberline/web/forms.py — FORMULARIOS (VALIDACIÓN DE ENTRADA + CSRF)
-----------------------------------------------------------------------------
 * Todos los formularios POST heredan de FlaskForm -> llevan token CSRF
   oculto y se rechazan si falta o no coincide (teoría WS Seguridad p.122).
 * Cada campo se valida en el SERVIDOR (tipo, rango, longitud, patrón).
   La validación del navegador (HTML5) es solo comodidad: se puede saltar.
   (teoría WS Seguridad p.117 "Sanitizar y validar los datos recibidos").
 * Los formularios de filtros (GET) no cambian datos: no necesitan CSRF.

 RA: PPS RA6 — OWASP 2025 A05 Injection / A01 (CSRF)
=============================================================================
"""
from __future__ import annotations

from decimal import Decimal

from flask_wtf import FlaskForm
from wtforms import DateField, DecimalField, IntegerField, RadioField, StringField, TextAreaField
from wtforms import SelectField as _WTFSelectField
from wtforms.fields.choices import SelectChoice
from wtforms.validators import DataRequired, Length, NumberRange, Optional, Regexp

from ..audit.audit_log import AuditAction, AuditOutcome
from ..mkd.models import MAX_CARD_LIMIT, MAX_EXPIRY_DAYS
from .presenters import MCC_LABELS, RISK_LABELS, SEVERITY_LABELS, STATUS_LABELS

MCC_PATTERN = r"^\d{4}$"
MCC_CHOICES = [(code, f"{code} · {label}") for code, label in MCC_LABELS.items()]
COUNTRY_CHOICES = [
    ("ES", "España"), ("FR", "Francia"), ("PT", "Portugal"), ("DE", "Alemania"),
    ("IT", "Italia"), ("GB", "Reino Unido"), ("US", "Estados Unidos"), ("CN", "China"),
]


def SelectField(label: str, *, choices: list[tuple[str, str]], **kwargs: object) -> _WTFSelectField:
    """SelectField con opciones SelectChoice (las tuplas están obsoletas en WTForms 3.3)."""
    return _WTFSelectField(label, choices=[SelectChoice(value, text) for value, text in choices], **kwargs)


class _GetForm(FlaskForm):
    """Formularios de búsqueda por GET (sin CSRF: no modifican nada)."""

    class Meta:
        csrf = False


class ConfirmForm(FlaskForm):
    """Formulario vacío: solo transporta el token CSRF (revocar, confirmar...)."""


class VirtualCardForm(FlaskForm):
    usage_type = RadioField(
        "Tipo de tarjeta",
        choices=[("SINGLE_USE", "De un solo uso"), ("PERMANENT", "Permanente (varios usos)")],
        default="SINGLE_USE",
        validators=[DataRequired()],
    )
    limit = DecimalField(
        "Límite (EUR)", places=2,
        validators=[DataRequired(), NumberRange(min=Decimal("0.01"), max=MAX_CARD_LIMIT)],
    )
    expires_in_days = IntegerField(
        "Caducidad (días)", default=30,
        validators=[DataRequired(), NumberRange(min=1, max=MAX_EXPIRY_DAYS)],
    )
    allowed_mcc = SelectField(
        "Restringir a categoría de comercio (MCC)",
        choices=[("", "Sin restricción")] + MCC_CHOICES,
        default="",
        validators=[Optional(), Regexp(MCC_PATTERN)],
    )
    merchant_restriction = StringField(
        "Restringir a un comercio concreto", validators=[Optional(), Length(max=120)],
    )


class PurchaseForm(FlaskForm):
    amount = DecimalField(
        "Importe (EUR)", places=2,
        validators=[DataRequired(), NumberRange(min=Decimal("0.01"), max=MAX_CARD_LIMIT)],
    )
    merchant_name = StringField("Comercio", validators=[DataRequired(), Length(min=2, max=120)])
    merchant_country = SelectField("País del comercio", choices=COUNTRY_CHOICES, default="ES")
    mcc = SelectField("Categoría (MCC)", choices=MCC_CHOICES, validators=[DataRequired(), Regexp(MCC_PATTERN)])


class UnblockForm(FlaskForm):
    reason = TextAreaField("Motivo de la solicitud", validators=[DataRequired(), Length(min=3, max=280)])


class TransactionFilterForm(_GetForm):
    status = SelectField("Estado", choices=[("", "Todos")] + list(STATUS_LABELS.items()), default="",
                         validators=[Optional()])
    risk_level = SelectField("Riesgo", choices=[("", "Todos")] + list(RISK_LABELS.items()), default="",
                             validators=[Optional()])
    date_from = DateField("Desde", validators=[Optional()])
    date_to = DateField("Hasta", validators=[Optional()])
    page = IntegerField("Página", default=1, validators=[Optional(), NumberRange(min=1, max=1000)])


class AlertFilterForm(_GetForm):
    status = SelectField("Estado", choices=[("", "Todas"), ("OPEN", "Abiertas"),
                                            ("ACKNOWLEDGED", "Confirmadas"), ("RESOLVED", "Resueltas")],
                         default="", validators=[Optional()])
    severity = SelectField("Severidad", choices=[("", "Todas")] + list(SEVERITY_LABELS.items()), default="",
                           validators=[Optional()])
    page = IntegerField("Página", default=1, validators=[Optional(), NumberRange(min=1, max=1000)])


class AuditFilterForm(_GetForm):
    actor = StringField("Usuario", validators=[Optional(), Length(max=64), Regexp(r"^[A-Za-z0-9._-]*$")])
    action = SelectField("Acción", choices=[("", "Todas")] + [(a.value, a.value) for a in AuditAction],
                         default="", validators=[Optional()])
    outcome = SelectField("Resultado", choices=[("", "Todos")] + [(o.value, o.value) for o in AuditOutcome],
                          default="", validators=[Optional()])
    page = IntegerField("Página", default=1, validators=[Optional(), NumberRange(min=1, max=10000)])
