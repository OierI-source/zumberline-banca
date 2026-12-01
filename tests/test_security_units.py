"""
tests/test_security_units.py — PRUEBAS UNITARIAS DE SEGURIDAD
Criptografía, auditoría (cadena HMAC), configuración, RBAC, bloqueo de
cuentas, informes CSV y modelos de entrada.
"""
from __future__ import annotations

import base64
import secrets
import sqlite3
from decimal import Decimal

import pytest
from pydantic import ValidationError

from zumberline.audit.audit_log import AuditAction, AuditLog, AuditOutcome
from zumberline.auth.store import LoginLockout, SessionStore
from zumberline.config import ConfigError, load_settings
from zumberline.crypto.cipher import DecryptionError, FieldCipher
from zumberline.crypto.signing import ReportSigner
from zumberline.mkd.models import PurchaseAuthorizationRequest, UsageType, VirtualCardRequest
from zumberline.security.rbac import Permission, Role, max_card_limit_for, permissions_for, roles_from_groups
from zumberline.services.reports import build_csv, sanitize_cell


def _key() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode()


# ---------------- AES-256-GCM ----------------
def test_cifrado_ida_y_vuelta():
    cipher = FieldCipher.from_base64(_key())
    token = cipher.encrypt("IP 10.0.0.1", b"ctx")
    assert token.startswith("v1:") and "10.0.0.1" not in token
    assert cipher.decrypt(token, b"ctx") == "IP 10.0.0.1"


def test_mismo_texto_cifrado_distinto_cada_vez():
    cipher = FieldCipher.from_base64(_key())
    assert cipher.encrypt("hola") != cipher.encrypt("hola")  # nonce aleatorio (a diferencia de ECB)


def test_manipulacion_detectada():
    cipher = FieldCipher.from_base64(_key())
    token = cipher.encrypt("dato")
    tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    with pytest.raises(DecryptionError):
        cipher.decrypt(tampered)
    with pytest.raises(DecryptionError):
        cipher.decrypt(token, b"otro-contexto")
    with pytest.raises(DecryptionError):
        FieldCipher.from_base64(_key()).decrypt(token)  # clave incorrecta


def test_clave_aes_debe_ser_de_256_bits():
    with pytest.raises(ValueError):
        FieldCipher(b"corta")


# ---------------- RSA-PSS ----------------
def test_firma_rsa(tmp_path):
    signer = ReportSigner.load_or_create(tmp_path / "k.pem", "clave-de-paso", allow_create=True)
    signature = signer.sign(b"informe")
    assert ReportSigner.verify(signer.public_key_pem(), b"informe", signature)
    assert not ReportSigner.verify(signer.public_key_pem(), b"informe alterado", signature)
    # Se puede volver a cargar desde disco con la contraseña
    reloaded = ReportSigner.load_or_create(tmp_path / "k.pem", "clave-de-paso", allow_create=False)
    assert reloaded.public_key_pem() == signer.public_key_pem()


def test_en_produccion_no_se_genera_clave(tmp_path):
    with pytest.raises(FileNotFoundError):
        ReportSigner.load_or_create(tmp_path / "no.pem", allow_create=False)


# ---------------- Auditoría (cadena HMAC) ----------------
@pytest.fixture()
def audit(tmp_path) -> AuditLog:
    return AuditLog(tmp_path / "a.db", secrets.token_bytes(32), FieldCipher.from_base64(_key()))


def test_auditoria_registra_y_cifra(audit, tmp_path):
    audit.record("ana", AuditAction.CARD_CREATE, AuditOutcome.SUCCESS, "card-1", {"ip": "10.1.1.1"})
    event = audit.list_events()[0]
    assert event.actor == "ana" and event.details["ip"] == "10.1.1.1"
    raw = sqlite3.connect(tmp_path / "a.db").execute("SELECT details_enc FROM audit_events").fetchone()[0]
    assert "10.1.1.1" not in raw   # en disco está cifrado


def test_cadena_integra(audit):
    for i in range(5):
        audit.record(f"u{i}", AuditAction.LOGIN_SUCCESS, AuditOutcome.SUCCESS)
    assert audit.verify_chain().ok
    assert audit.verify_chain().checked == 5


def test_modificar_un_evento_rompe_la_cadena(audit, tmp_path):
    for i in range(4):
        audit.record(f"u{i}", AuditAction.LOGIN_SUCCESS, AuditOutcome.SUCCESS)
    db = sqlite3.connect(tmp_path / "a.db")
    db.execute("UPDATE audit_events SET actor = 'atacante' WHERE id = 2")
    db.commit()
    result = audit.verify_chain()
    assert not result.ok and result.broken_at == 2


def test_borrar_un_evento_rompe_la_cadena(audit, tmp_path):
    for i in range(4):
        audit.record(f"u{i}", AuditAction.LOGIN_SUCCESS, AuditOutcome.SUCCESS)
    db = sqlite3.connect(tmp_path / "a.db")
    db.execute("DELETE FROM audit_events WHERE id = 2")
    db.commit()
    assert audit.verify_chain().broken_at == 3


def test_filtros_de_auditoria_parametrizados(audit):
    audit.record("ana", AuditAction.LOGIN_SUCCESS, AuditOutcome.SUCCESS)
    audit.record("bruno", AuditAction.LOGIN_FAILURE, AuditOutcome.FAILURE)
    assert audit.count(actor="ana") == 1
    assert audit.count(actor="' OR '1'='1") == 0   # intento de inyección SQL
    assert [e.actor for e in audit.list_events(outcome="FAILURE")] == ["bruno"]


# ---------------- Configuración ----------------
def _base_env(**extra: str) -> dict[str, str]:
    env = {
        "APP_ENV": "production", "SECRET_KEY": "x" * 40, "AUDIT_HMAC_KEY": "y" * 40,
        "DATA_ENCRYPTION_KEY": _key(), "AUTH_PROVIDERS": "oidc", "OIDC_ISSUER": "https://sso.test/realms/z",
        "OIDC_CLIENT_ID": "c", "OIDC_CLIENT_SECRET": "s", "MKD_CLIENT_ID": "id", "MKD_CLIENT_SECRET": "sec",
    }
    env.update(extra)
    return env


def test_configuracion_de_produccion_valida():
    assert load_settings(_base_env()).is_production


@pytest.mark.parametrize("override", [
    {"AUTH_PROVIDERS": "dev", "DEV_USERS_PASSWORD": "x"},   # usuarios demo en producción
    {"MKD_BASE_URL": "http://banco.passerlabs.com"},       # API sin HTTPS
    {"SECRET_KEY": "corta"},                               # secreto débil
    {"DATA_ENCRYPTION_KEY": "no-base64"},                  # clave AES inválida
    {"OIDC_ISSUER": "http://sso.test/realms/z"},           # SSO sin HTTPS
    {"MKD_CLIENT_SECRET": ""},                             # sin credenciales del banco
    {"AUTH_PROVIDERS": "ldap", "LDAP_URL": "ldap://x", "LDAP_START_TLS": "false", "LDAP_BIND_DN": "cn=s",
     "LDAP_BIND_PASSWORD": "p", "LDAP_USER_BASE_DN": "ou=u", "LDAP_GROUP_BASE_DN": "ou=g"},  # LDAP en claro
])
def test_configuracion_insegura_no_arranca(override):
    with pytest.raises(ConfigError):
        load_settings(_base_env(**override))


def test_por_defecto_el_entorno_es_produccion():
    env = _base_env()
    del env["APP_ENV"]
    assert load_settings(env).is_production


# ---------------- RBAC ----------------
def test_roles_desde_grupos():
    mapping = {"zl-operadores": "OPERATOR", "zl-administradores": "ADMIN"}
    assert roles_from_groups(["/zl-operadores"], mapping) == {Role.OPERATOR}
    assert roles_from_groups(["cn=zl-administradores,ou=grupos,dc=z"], mapping) == {Role.ADMIN}
    assert roles_from_groups(["grupo-desconocido"], mapping) == frozenset()


def test_minimo_privilegio():
    assert Permission.CARDS_CREATE not in permissions_for({Role.VIEWER})
    assert Permission.AUDIT_VIEW not in permissions_for({Role.OPERATOR})
    assert Permission.CARDS_VIEW not in permissions_for({Role.AUDITOR})
    assert permissions_for({Role.ADMIN}) == frozenset(Permission)
    assert max_card_limit_for({Role.OPERATOR}) == Decimal("1000.00")
    assert max_card_limit_for({Role.VIEWER}) == Decimal("0")


# ---------------- Sesiones y bloqueo ----------------
def test_bloqueo_temporal(tmp_path):
    now = [0.0]
    lock = LoginLockout(tmp_path / "s.db", threshold=3, lock_minutes=1, clock=lambda: now[0])
    assert not lock.register_failure("Ana")
    assert not lock.register_failure("ana")
    assert lock.register_failure("ANA")          # 3er fallo -> bloqueada (sin distinguir mayúsculas)
    assert lock.is_locked("ana")
    now[0] = 61                                  # pasa el tiempo de bloqueo
    assert not lock.is_locked("ana")
    assert not lock.register_failure("ana")      # el contador vuelve a empezar


def test_sesion_absoluta_caduca(tmp_path):
    now = [0.0]
    store = SessionStore(tmp_path / "s.db", clock=lambda: now[0])
    sid = store.create("ana")
    for t in range(0, 7200, 600):                # actividad continua cada 10 min
        now[0] = t
        assert store.validate(sid, idle_seconds=900, absolute_seconds=3600) == (t <= 3600)


# ---------------- Informes / entrada ----------------
@pytest.mark.parametrize("payload", ["=HYPERLINK(\"http://x\")", "+1", "-2", "@SUM(A1)"])
def test_csv_injection_neutralizada(payload):
    assert sanitize_cell(payload).startswith("'")
    assert build_csv(["c"], [[payload]]).decode("utf-8-sig").splitlines()[1].startswith("'") or \
        build_csv(["c"], [[payload]]).decode("utf-8-sig").splitlines()[1].startswith("\"'")


def test_modelos_validan_la_entrada():
    with pytest.raises(ValidationError):
        VirtualCardRequest(usage_type=UsageType.PERMANENT, limit=Decimal("5000.01"))
    with pytest.raises(ValidationError):
        VirtualCardRequest(usage_type=UsageType.PERMANENT, limit=Decimal("10"), allowed_mcc="12a4")
    with pytest.raises(ValidationError):
        PurchaseAuthorizationRequest(amount=Decimal("5"), merchant_name="X", mcc="5411")
    ok = PurchaseAuthorizationRequest(amount=Decimal("5"), merchant_name=" Tienda ", merchant_country="es", mcc="5411")
    assert ok.merchant_name == "Tienda" and ok.merchant_country == "ES"
