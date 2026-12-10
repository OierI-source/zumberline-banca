"""
portal/config.py — Configuración del portal, leída de variables de entorno
(/etc/zumberline/portal.env en el servidor). Se valida al arrancar.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Mapping

MIN_SECRET = 32
VALID_ENVS = frozenset({"development", "testing", "production"})


class PortalConfigError(RuntimeError):
    """Configuración inválida o insegura: el portal no arranca."""


def _groups(raw: str) -> frozenset[str]:
    return frozenset(g.strip().lower() for g in raw.split(",") if g.strip())


def _int(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name, "").strip()
    try:
        return int(raw) if raw else default
    except ValueError as exc:
        raise PortalConfigError(f"{name} debe ser un número entero") from exc


@dataclass(frozen=True)
class PortalSettings:
    env: str
    secret_key: str
    oidc_issuer: str
    oidc_client_id: str
    oidc_client_secret: str
    banca_url: str
    banca_groups: frozenset[str]
    calidad_url: str
    calidad_groups: frozenset[str]
    session_idle_minutes: int = 15
    session_absolute_hours: int = 8

    @property
    def is_production(self) -> bool:
        return self.env == "production"


def load_portal_settings(env: Mapping[str, str] | None = None) -> PortalSettings:
    env = os.environ if env is None else env
    get = lambda name, default="": env.get(name, default).strip()  # noqa: E731
    settings = PortalSettings(
        env=get("APP_ENV", "production").lower(),
        secret_key=get("PORTAL_SECRET_KEY"),
        oidc_issuer=get("OIDC_ISSUER").rstrip("/"),
        oidc_client_id=get("OIDC_CLIENT_ID", "zumberline-portal"),
        oidc_client_secret=get("OIDC_CLIENT_SECRET"),
        banca_url=get("PORTAL_BANCA_URL", "https://banca.zumberline.local/sso/login"),
        banca_groups=_groups(get("PORTAL_BANCA_GROUPS", "banca_gestion,banca_consulta")),
        calidad_url=get("PORTAL_CALIDAD_URL", "https://10.11.0.73/wp-login.php"),
        calidad_groups=_groups(get("PORTAL_CALIDAD_GROUPS", "admin_tecnico,responsable_calidad,responsable,usuario")),
        session_idle_minutes=_int(env, "SESSION_IDLE_MINUTES", 15),
        session_absolute_hours=_int(env, "SESSION_ABSOLUTE_HOURS", 8),
    )
    _validate(settings)
    return settings


def _validate(s: PortalSettings) -> None:
    errors: list[str] = []
    if s.env not in VALID_ENVS:
        errors.append(f"APP_ENV debe ser uno de {sorted(VALID_ENVS)}")
    if len(s.secret_key) < MIN_SECRET:
        errors.append(f"PORTAL_SECRET_KEY debe tener al menos {MIN_SECRET} caracteres")
    for name in ("oidc_issuer", "oidc_client_id", "oidc_client_secret"):
        if not getattr(s, name):
            errors.append(f"{name.upper()} es obligatorio")
    if not s.banca_groups or not s.calidad_groups:
        errors.append("PORTAL_BANCA_GROUPS y PORTAL_CALIDAD_GROUPS no pueden estar vacíos")
    if s.session_idle_minutes < 1 or s.session_absolute_hours < 1:
        errors.append("SESSION_IDLE_MINUTES y SESSION_ABSOLUTE_HOURS deben ser mayores que 0")
    if s.is_production:
        for name in ("oidc_issuer", "banca_url", "calidad_url"):
            if not getattr(s, name).startswith("https://"):
                errors.append(f"{name.upper()} debe usar https:// en producción")
    if errors:
        raise PortalConfigError("Configuración del portal inválida:\n  - " + "\n  - ".join(errors))
