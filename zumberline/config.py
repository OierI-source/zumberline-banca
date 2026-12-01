"""
=============================================================================
 zumberline/config.py — CONFIGURACIÓN CENTRALIZADA Y VALIDADA
-----------------------------------------------------------------------------
 QUÉ HACE
   Lee TODA la configuración de la aplicación desde variables de entorno
   (fichero .env en desarrollo) y la valida al arrancar ("fail fast").

 POR QUÉ ASÍ (seguridad)
   * Ningún secreto (client_secret de MKD, claves LDAP, SECRET_KEY...) está
     escrito en el código fuente  -> OWASP Top 10 2025: A02 (Security
     Misconfiguration) y A04 (Cryptographic Failures).
   * En PRODUCCIÓN la app se NIEGA a arrancar si detecta una configuración
     insegura (HTTP en vez de HTTPS, SECRET_KEY corta, login de desarrollo...).

 DÓNDE SE USA
   create_app() en zumberline/__init__.py llama a load_settings() y guarda el
   resultado en app.config["SETTINGS"].

 RA: PPS RA6 (configurar de forma segura), RA8 (despliegue seguro)
=============================================================================
"""
from __future__ import annotations

import base64
import binascii
import os
from dataclasses import dataclass
from typing import Mapping

# Entornos válidos de ejecución
ENV_DEVELOPMENT = "development"
ENV_TESTING = "testing"
ENV_PRODUCTION = "production"
VALID_ENVS = frozenset({ENV_DEVELOPMENT, ENV_TESTING, ENV_PRODUCTION})

# Proveedores de autenticación soportados (ver zumberline/auth/providers/)
AUTH_PROVIDER_LDAP = "ldap"   # Login con usuario/contraseña contra LDAP
AUTH_PROVIDER_OIDC = "oidc"   # Single Sign-On (Keycloak, OpenID Connect)
AUTH_PROVIDER_DEV = "dev"     # Usuarios de prueba (SOLO desarrollo)
VALID_AUTH_PROVIDERS = frozenset({AUTH_PROVIDER_LDAP, AUTH_PROVIDER_OIDC, AUTH_PROVIDER_DEV})

MIN_SECRET_KEY_LENGTH = 32
AES256_KEY_BYTES = 32


class ConfigError(RuntimeError):
    """Configuración inválida o insegura: la aplicación no debe arrancar."""


# ---------------------------------------------------------------------------
# Lectura tipada de variables de entorno
# ---------------------------------------------------------------------------
def _get(env: Mapping[str, str], name: str, default: str = "") -> str:
    return env.get(name, default).strip()


def _get_bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "si", "sí", "on"}


def _get_int(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"La variable {name} debe ser un número entero.") from exc


def _parse_group_role_map(raw: str) -> dict[str, str]:
    """
    Convierte "zl-administradores:ADMIN,zl-operadores:OPERATOR" en un dict.
    Relaciona GRUPOS del directorio LDAP / Keycloak con ROLES de la app.
    """
    mapping: dict[str, str] = {}
    for pair in filter(None, (p.strip() for p in raw.split(","))):
        if ":" not in pair:
            raise ConfigError(f"Entrada inválida en GROUP_ROLE_MAP: '{pair}' (formato grupo:ROL)")
        group, role = (part.strip() for part in pair.split(":", 1))
        mapping[group.lower()] = role.upper()
    return mapping


DEFAULT_GROUP_ROLE_MAP = (
    "zl-administradores:ADMIN,"
    "zl-operadores:OPERATOR,"
    "zl-riesgos:RISK_ANALYST,"
    "zl-consulta:VIEWER,"
    "zl-auditores:AUDITOR"
)


# ---------------------------------------------------------------------------
# Objeto inmutable con toda la configuración
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Settings:
    env: str
    secret_key: str

    # --- API MKD Fintech (banco.passerlabs.com) ---
    mkd_base_url: str
    mkd_client_id: str
    mkd_client_secret: str
    mkd_timeout_seconds: int

    # --- Autenticación ---
    auth_providers: tuple[str, ...]
    group_role_map: Mapping[str, str]
    dev_users_password: str

    # LDAP
    ldap_url: str
    ldap_bind_dn: str
    ldap_bind_password: str
    ldap_user_base_dn: str
    ldap_group_base_dn: str
    ldap_user_attr: str
    ldap_user_object_class: str
    ldap_start_tls: bool
    ldap_ca_cert_file: str

    # OIDC / SSO (Keycloak)
    oidc_issuer: str
    oidc_client_id: str
    oidc_client_secret: str

    # --- Sesión ---
    session_idle_minutes: int
    session_absolute_hours: int

    # --- Auditoría y criptografía (ver zumberline/crypto/) ---
    audit_db_path: str
    audit_hmac_key: str            # HMAC-SHA256: integridad de la cadena de auditoría
    data_encryption_key: str       # AES-256-GCM (base64, 32 bytes): datos personales en reposo
    report_signing_key_file: str   # RSA (PEM): firma digital de informes exportados
    report_signing_key_password: str

    # --- Protección del login ---
    login_rate_limit: str
    lockout_threshold: int         # nº de intentos fallidos antes de bloquear la cuenta
    lockout_minutes: int           # duración del bloqueo

    # --- Otros ---
    proxy_count: int

    @property
    def is_production(self) -> bool:
        return self.env == ENV_PRODUCTION

    @property
    def is_testing(self) -> bool:
        return self.env == ENV_TESTING


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    """Construye Settings a partir del entorno y lo valida."""
    env = os.environ if env is None else env
    # Si no se indica entorno se asume PRODUCCIÓN: el modo más estricto.
    app_env = _get(env, "APP_ENV", ENV_PRODUCTION).lower()

    providers = tuple(
        p.strip().lower() for p in _get(env, "AUTH_PROVIDERS", "ldap,oidc").split(",") if p.strip()
    )

    settings = Settings(
        env=app_env,
        secret_key=_get(env, "SECRET_KEY"),
        mkd_base_url=_get(env, "MKD_BASE_URL", "https://banco.passerlabs.com").rstrip("/"),
        mkd_client_id=_get(env, "MKD_CLIENT_ID"),
        mkd_client_secret=_get(env, "MKD_CLIENT_SECRET"),
        mkd_timeout_seconds=_get_int(env, "MKD_TIMEOUT_SECONDS", 10),
        auth_providers=providers,
        group_role_map=_parse_group_role_map(_get(env, "GROUP_ROLE_MAP", DEFAULT_GROUP_ROLE_MAP)),
        dev_users_password=_get(env, "DEV_USERS_PASSWORD"),
        ldap_url=_get(env, "LDAP_URL"),
        ldap_bind_dn=_get(env, "LDAP_BIND_DN"),
        ldap_bind_password=_get(env, "LDAP_BIND_PASSWORD"),
        ldap_user_base_dn=_get(env, "LDAP_USER_BASE_DN"),
        ldap_group_base_dn=_get(env, "LDAP_GROUP_BASE_DN"),
        ldap_user_attr=_get(env, "LDAP_USER_ATTR", "uid"),
        ldap_user_object_class=_get(env, "LDAP_USER_OBJECT_CLASS", "inetOrgPerson"),
        ldap_start_tls=_get_bool(env, "LDAP_START_TLS", True),
        ldap_ca_cert_file=_get(env, "LDAP_CA_CERT_FILE"),
        oidc_issuer=_get(env, "OIDC_ISSUER").rstrip("/"),
        oidc_client_id=_get(env, "OIDC_CLIENT_ID"),
        oidc_client_secret=_get(env, "OIDC_CLIENT_SECRET"),
        session_idle_minutes=_get_int(env, "SESSION_IDLE_MINUTES", 15),
        session_absolute_hours=_get_int(env, "SESSION_ABSOLUTE_HOURS", 8),
        audit_db_path=_get(env, "AUDIT_DB_PATH", "instance/audit.db"),
        audit_hmac_key=_get(env, "AUDIT_HMAC_KEY"),
        data_encryption_key=_get(env, "DATA_ENCRYPTION_KEY"),
        report_signing_key_file=_get(env, "REPORT_SIGNING_KEY_FILE", "instance/report_signing_key.pem"),
        report_signing_key_password=_get(env, "REPORT_SIGNING_KEY_PASSWORD"),
        login_rate_limit=_get(env, "LOGIN_RATE_LIMIT", "10 per minute;50 per hour"),
        lockout_threshold=_get_int(env, "LOCKOUT_THRESHOLD", 5),
        lockout_minutes=_get_int(env, "LOCKOUT_MINUTES", 15),
        proxy_count=_get_int(env, "PROXY_COUNT", 0),
    )
    _validate(settings)
    return settings


# ---------------------------------------------------------------------------
# Validación: cada regla es un control de seguridad documentable
# ---------------------------------------------------------------------------
def _validate(s: Settings) -> None:
    errors: list[str] = []

    if s.env not in VALID_ENVS:
        errors.append(f"APP_ENV debe ser uno de {sorted(VALID_ENVS)}")

    unknown = set(s.auth_providers) - VALID_AUTH_PROVIDERS
    if unknown:
        errors.append(f"AUTH_PROVIDERS contiene proveedores desconocidos: {sorted(unknown)}")
    if not s.auth_providers:
        errors.append("Debe configurarse al menos un proveedor de autenticación (AUTH_PROVIDERS)")

    # La API de MKD se consume SIEMPRE por HTTPS: por HTTP las credenciales
    # viajarían en claro (el servidor responde 301, pero la petición ya salió).
    if not s.mkd_base_url.startswith("https://"):
        errors.append("MKD_BASE_URL debe usar https://")

    if len(s.secret_key) < MIN_SECRET_KEY_LENGTH:
        errors.append(f"SECRET_KEY debe tener al menos {MIN_SECRET_KEY_LENGTH} caracteres")
    if len(s.audit_hmac_key) < MIN_SECRET_KEY_LENGTH:
        errors.append(f"AUDIT_HMAC_KEY debe tener al menos {MIN_SECRET_KEY_LENGTH} caracteres")
    if not _is_aes256_key(s.data_encryption_key):
        errors.append("DATA_ENCRYPTION_KEY debe ser una clave AES-256 en base64 (32 bytes). "
                      "Genérala con: python -m zumberline.crypto.keys")
    if s.lockout_threshold < 1 or s.lockout_minutes < 1:
        errors.append("LOCKOUT_THRESHOLD y LOCKOUT_MINUTES deben ser mayores que 0")

    if AUTH_PROVIDER_LDAP in s.auth_providers:
        # La cuenta de servicio es obligatoria: NO se permiten búsquedas anónimas
        # (teoría LDAP p.81 "autenticación BIND ... evitar usuario anónimo").
        for name in ("ldap_url", "ldap_bind_dn", "ldap_bind_password", "ldap_user_base_dn", "ldap_group_base_dn"):
            if not getattr(s, name):
                errors.append(f"{name.upper()} es obligatorio con el proveedor LDAP")

    if AUTH_PROVIDER_OIDC in s.auth_providers:
        for name in ("oidc_issuer", "oidc_client_id", "oidc_client_secret"):
            if not getattr(s, name):
                errors.append(f"{name.upper()} es obligatorio con el proveedor OIDC (SSO)")

    if AUTH_PROVIDER_DEV in s.auth_providers and not s.dev_users_password:
        errors.append("DEV_USERS_PASSWORD es obligatorio con el proveedor 'dev'")

    if s.is_production:
        errors.extend(_production_rules(s))

    if errors:
        raise ConfigError("Configuración inválida:\n  - " + "\n  - ".join(errors))


def _is_aes256_key(value: str) -> bool:
    """Comprueba que el valor sea base64 válido que decodifique a 32 bytes (256 bits)."""
    try:
        return len(base64.b64decode(value, validate=True)) == AES256_KEY_BYTES
    except (binascii.Error, ValueError):
        return False


def _production_rules(s: Settings) -> list[str]:
    """Reglas extra que SOLO aplican en producción (bastionado)."""
    errors: list[str] = []
    if AUTH_PROVIDER_DEV in s.auth_providers:
        errors.append("El proveedor 'dev' (usuarios de prueba) está PROHIBIDO en producción")
    if not (s.mkd_client_id and s.mkd_client_secret):
        errors.append("MKD_CLIENT_ID y MKD_CLIENT_SECRET son obligatorios en producción")
    if s.ldap_url and not (s.ldap_url.startswith("ldaps://") or s.ldap_start_tls):
        errors.append("LDAP debe ir cifrado en producción (ldaps:// o LDAP_START_TLS=true)")
    if s.oidc_issuer and not s.oidc_issuer.startswith("https://"):
        errors.append("OIDC_ISSUER debe usar https:// en producción")
    return errors
