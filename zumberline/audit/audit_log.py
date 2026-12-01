"""
=============================================================================
 zumberline/audit/audit_log.py — REGISTRO DE AUDITORÍA A PRUEBA DE MANIPULACIÓN
-----------------------------------------------------------------------------
 QUÉ HACE
   Guarda QUIÉN hizo QUÉ, CUÁNDO, sobre QUÉ elemento y con qué RESULTADO
   (logins, accesos denegados, tarjetas creadas/revocadas, exportaciones...).

 REQUISITO DEL RETO: "seguridad, confidencialidad, INTEGRIDAD, TRAZABILIDAD
 y control de acceso a la información".

 TEORÍA
   * WS Seguridad p.130 "Auditoría y registro: registrar solicitudes y
     eventos relevantes para detectar patrones de actividad sospechosa".
   * SSO p.93 "Monitoreo constante y auditorías".
   * WS Seguridad p.128 "Protección contra manipulaciones / firmas".
   * OWASP 2025 A09 Logging & Alerting Failures, A08 Data Integrity Failures.

 CÓMO SE PROTEGE
   1. INTEGRIDAD — cadena HMAC-SHA256 (tipo blockchain):
        mac_n = HMAC(clave, mac_{n-1} | fecha | actor | acción | ... )
      Si alguien modifica o borra un registro intermedio, todos los MAC
      siguientes dejan de cuadrar -> verify_chain() lo detecta y dice dónde.
      Sin la clave HMAC (AUDIT_HMAC_KEY) no se puede recalcular la cadena.
   2. CONFIDENCIALIDAD — los detalles (IP, navegador, datos de la operación)
      se cifran con AES-256-GCM (crypto/cipher.py) -> datos personales
      protegidos en reposo (RGPD).
   3. Solo se AÑADE: la aplicación no tiene ninguna función para editar
      ni borrar eventos.
   4. Consultas SQL parametrizadas (sin inyección SQL).

 RA: PPS RA5/RA6, Bastionado RA4
=============================================================================
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Iterator

from ..crypto.cipher import DecryptionError, FieldCipher

GENESIS_MAC = "0" * 64      # "bloque génesis" de la cadena
FIELD_SEPARATOR = "\x1f"    # separador que no puede aparecer en los campos
_FILTER_COLUMNS = ("actor", "action", "outcome")   # lista blanca de columnas filtrables


class AuditAction(str, Enum):
    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    LOGIN_FAILURE = "LOGIN_FAILURE"
    LOGIN_LOCKED = "LOGIN_LOCKED"
    LOGIN_NO_ACCESS = "LOGIN_NO_ACCESS"
    LOGOUT = "LOGOUT"
    SESSION_EXPIRED = "SESSION_EXPIRED"
    ACCESS_DENIED = "ACCESS_DENIED"
    CARD_CREATE = "CARD_CREATE"
    CARD_REVOKE = "CARD_REVOKE"
    CARD_PURCHASE = "CARD_PURCHASE"
    CARD_UNBLOCK_REQUEST = "CARD_UNBLOCK_REQUEST"
    ALERT_ACKNOWLEDGE = "ALERT_ACKNOWLEDGE"
    TRANSACTIONS_EXPORT = "TRANSACTIONS_EXPORT"
    AUDIT_EXPORT = "AUDIT_EXPORT"
    AUDIT_VERIFY = "AUDIT_VERIFY"
    BANK_API_ERROR = "BANK_API_ERROR"


class AuditOutcome(str, Enum):
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    DENIED = "DENIED"


@dataclass(frozen=True)
class AuditEvent:
    id: int
    timestamp: datetime
    actor: str
    action: str
    outcome: str
    target: str | None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ChainVerification:
    ok: bool
    checked: int
    broken_at: int | None = None   # id del primer registro manipulado


_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    outcome     TEXT NOT NULL,
    target      TEXT,
    details_enc TEXT NOT NULL,
    prev_mac    TEXT NOT NULL,
    mac         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_audit_actor  ON audit_events(actor);
CREATE INDEX IF NOT EXISTS ix_audit_action ON audit_events(action);
"""


class AuditLog:
    def __init__(self, db_path: str | Path, hmac_key: bytes, cipher: FieldCipher,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> None:
        if len(hmac_key) < 32:
            raise ValueError("La clave HMAC de auditoría debe tener al menos 32 bytes")
        self._db_path = str(db_path)
        self._hmac_key = hmac_key
        self._cipher = cipher
        self._clock = clock
        self._lock = threading.Lock()
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self._db_path, timeout=10, isolation_level=None)  # transacciones manuales
        try:
            yield conn
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Escritura
    # ------------------------------------------------------------------
    def record(self, actor: str, action: AuditAction, outcome: AuditOutcome,
               target: str | None = None, details: dict[str, Any] | None = None) -> int:
        timestamp = self._clock().isoformat()
        plain_details = json.dumps(details or {}, ensure_ascii=False, sort_keys=True, default=str)
        details_enc = self._cipher.encrypt(plain_details, self._aad(timestamp, actor, action.value))

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")   # nadie más escribe mientras enlazamos la cadena
            try:
                row = conn.execute("SELECT mac FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
                prev_mac = row[0] if row else GENESIS_MAC
                mac = self._mac(prev_mac, timestamp, actor, action.value, outcome.value, target, details_enc)
                cursor = conn.execute(
                    "INSERT INTO audit_events (ts, actor, action, outcome, target, details_enc, prev_mac, mac) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (timestamp, actor, action.value, outcome.value, target, details_enc, prev_mac, mac),
                )
                conn.execute("COMMIT")
            except sqlite3.Error:
                conn.execute("ROLLBACK")
                raise
        return int(cursor.lastrowid or 0)

    # ------------------------------------------------------------------
    # Lectura
    # ------------------------------------------------------------------
    def list_events(self, *, limit: int = 50, offset: int = 0, actor: str | None = None,
                    action: str | None = None, outcome: str | None = None) -> list[AuditEvent]:
        where, params = self._filters(actor, action, outcome)
        # bandit B608 = falso positivo revisado: `where` solo contiene nombres de
        # columna FIJOS de _FILTER_COLUMNS; los valores del usuario van como parámetros (?).
        columns = "id, ts, actor, action, outcome, target, details_enc"
        query = f"SELECT {columns} FROM audit_events{where} ORDER BY id DESC LIMIT ? OFFSET ?"  # nosec B608
        with self._connect() as conn:
            rows = conn.execute(query, (*params, limit, offset)).fetchall()
        return [self._to_event(row) for row in rows]

    def count(self, *, actor: str | None = None, action: str | None = None, outcome: str | None = None) -> int:
        where, params = self._filters(actor, action, outcome)
        with self._connect() as conn:
            # bandit B608: falso positivo revisado (mismo caso que en list_events)
            query = f"SELECT COUNT(*) FROM audit_events{where}"  # nosec B608
            return int(conn.execute(query, params).fetchone()[0])

    def verify_chain(self) -> ChainVerification:
        """Recalcula toda la cadena HMAC y comprueba que nada ha sido alterado."""
        expected_prev = GENESIS_MAC
        checked = 0
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, ts, actor, action, outcome, target, details_enc, prev_mac, mac "
                "FROM audit_events ORDER BY id ASC"
            )
            for event_id, ts, actor, action, outcome, target, details_enc, prev_mac, mac in rows:
                recalculated = self._mac(prev_mac, ts, actor, action, outcome, target, details_enc)
                if prev_mac != expected_prev or not hmac.compare_digest(recalculated, mac):
                    return ChainVerification(ok=False, checked=checked, broken_at=event_id)
                expected_prev = mac
                checked += 1
        return ChainVerification(ok=True, checked=checked)

    # ------------------------------------------------------------------
    # Utilidades internas
    # ------------------------------------------------------------------
    @staticmethod
    def _filters(actor: str | None, action: str | None, outcome: str | None) -> tuple[str, tuple[str, ...]]:
        clauses, params = [], []
        for column, value in zip(_FILTER_COLUMNS, (actor, action, outcome)):
            if value:
                clauses.append(f"{column} = ?")   # nombre de columna fijo, valor parametrizado
                params.append(value)
        return (" WHERE " + " AND ".join(clauses)) if clauses else "", tuple(params)

    def _to_event(self, row: tuple[Any, ...]) -> AuditEvent:
        event_id, ts, actor, action, outcome, target, details_enc = row
        try:
            details = json.loads(self._cipher.decrypt(details_enc, self._aad(ts, actor, action)))
        except (DecryptionError, json.JSONDecodeError):
            details = {"error": "Detalle no descifrable (posible manipulación)"}
        return AuditEvent(
            id=event_id,
            timestamp=datetime.fromisoformat(ts),
            actor=actor,
            action=action,
            outcome=outcome,
            target=target,
            details=details,
        )

    @staticmethod
    def _aad(timestamp: str, actor: str, action: str) -> bytes:
        return f"{timestamp}|{actor}|{action}".encode("utf-8")

    def _mac(self, prev_mac: str, timestamp: str, actor: str, action: str, outcome: str,
             target: str | None, details_enc: str) -> str:
        message = FIELD_SEPARATOR.join([prev_mac, timestamp, actor, action, outcome, target or "", details_enc])
        return hmac.new(self._hmac_key, message.encode("utf-8"), hashlib.sha256).hexdigest()
