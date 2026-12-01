"""
=============================================================================
 zumberline/auth/store.py — SESIONES REVOCABLES Y BLOQUEO DE CUENTAS
-----------------------------------------------------------------------------
 QUÉ HACE (base de datos SQLite instance/security.db)
   1. SessionStore: registro de sesiones activas en el SERVIDOR.
      La cookie del navegador solo lleva un identificador aleatorio (sid).
      Al cerrar sesión o al caducar, el sid se revoca: aunque alguien haya
      robado la cookie, ya no sirve.
      -> Teoría Autenticación p.60 "Secuestro de sesión (session hijacking):
         cómo protegerse contra el robo de tokens o cookies de sesión".
      -> Teoría SSO p.93 "Política de sesiones y tokens".
   2. LoginLockout: bloqueo temporal de una cuenta tras N intentos fallidos.
      -> Teoría Autenticación p.60 "Ataques de fuerza bruta: bloquear cuentas
         tras múltiples intentos fallidos".
      -> Teoría Desarrollo seguro p.29 "No hay contador de intentos" (fallo).
      El bloqueo es TEMPORAL (LOCKOUT_MINUTES) para que un atacante no pueda
      dejar bloqueada una cuenta para siempre (denegación de servicio).

 Todas las consultas SQL usan parámetros (?) -> sin inyección SQL
 (OWASP 2025 A05 Injection).

 RA: Bastionado RA4/RA5, PPS RA6
=============================================================================
"""
from __future__ import annotations

import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator

SID_BYTES = 32

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    sid         TEXT PRIMARY KEY,
    username    TEXT NOT NULL,
    created_at  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    revoked     INTEGER NOT NULL DEFAULT 0,
    id_token    TEXT            -- ID token de Keycloak (solo para el logout SSO)
);
CREATE INDEX IF NOT EXISTS ix_sessions_username ON sessions(username);
CREATE TABLE IF NOT EXISTS login_failures (
    username     TEXT PRIMARY KEY,
    failures     INTEGER NOT NULL,
    locked_until REAL NOT NULL DEFAULT 0
);
"""


class _SQLiteStore:
    """Base común: abre conexiones cortas a SQLite (seguras entre hilos)."""

    def __init__(self, db_path: str | Path, clock: Callable[[], float] = time.time) -> None:
        self._db_path = str(db_path)
        self._clock = clock
        self._lock = threading.Lock()
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self._db_path, timeout=10)
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()


class SessionStore(_SQLiteStore):
    def create(self, username: str, id_token: str | None = None) -> str:
        sid = secrets.token_urlsafe(SID_BYTES)   # imposible de adivinar
        now = self._clock()
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO sessions (sid, username, created_at, last_seen, id_token) VALUES (?, ?, ?, ?, ?)",
                (sid, username, now, now, id_token),
            )
        return sid

    def id_token_for(self, sid: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute("SELECT id_token FROM sessions WHERE sid = ?", (sid,)).fetchone()
        return row[0] if row else None

    def validate(self, sid: str, *, idle_seconds: int, absolute_seconds: int) -> bool:
        """
        True si la sesión existe, no está revocada y no ha superado ni el
        tiempo de inactividad ni el tiempo máximo absoluto. Si es válida
        actualiza `last_seen`; si no, la revoca.
        """
        now = self._clock()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT created_at, last_seen, revoked FROM sessions WHERE sid = ?", (sid,)
            ).fetchone()
            if row is None:
                return False
            created_at, last_seen, revoked = row
            expired = (now - last_seen > idle_seconds) or (now - created_at > absolute_seconds)
            if revoked or expired:
                conn.execute("UPDATE sessions SET revoked = 1 WHERE sid = ?", (sid,))
                return False
            conn.execute("UPDATE sessions SET last_seen = ? WHERE sid = ?", (now, sid))
            return True

    def revoke(self, sid: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("UPDATE sessions SET revoked = 1 WHERE sid = ?", (sid,))

    def revoke_all_for(self, username: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("UPDATE sessions SET revoked = 1 WHERE username = ?", (username,))

    def purge_older_than(self, seconds: int) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE last_seen < ?", (self._clock() - seconds,))


class LoginLockout(_SQLiteStore):
    def __init__(self, db_path: str | Path, *, threshold: int, lock_minutes: int,
                 clock: Callable[[], float] = time.time) -> None:
        super().__init__(db_path, clock)
        self._threshold = threshold
        self._lock_seconds = lock_minutes * 60

    @staticmethod
    def _key(username: str) -> str:
        return username.strip().lower()

    def seconds_remaining(self, username: str) -> int:
        """Segundos de bloqueo restantes (0 si la cuenta no está bloqueada)."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT locked_until FROM login_failures WHERE username = ?", (self._key(username),)
            ).fetchone()
        if not row:
            return 0
        return max(0, int(row[0] - self._clock()))

    def is_locked(self, username: str) -> bool:
        return self.seconds_remaining(username) > 0

    def register_failure(self, username: str) -> bool:
        """Suma un fallo. Devuelve True si con este fallo la cuenta queda bloqueada."""
        key = self._key(username)
        now = self._clock()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT failures, locked_until FROM login_failures WHERE username = ?", (key,)
            ).fetchone()
            failures = 1
            if row:
                previous, locked_until = row
                # Si un bloqueo anterior ya terminó, se empieza a contar de nuevo
                failures = 1 if (locked_until and locked_until <= now) else previous + 1
            locked_until = now + self._lock_seconds if failures >= self._threshold else 0
            conn.execute(
                "INSERT INTO login_failures (username, failures, locked_until) VALUES (?, ?, ?) "
                "ON CONFLICT(username) DO UPDATE SET failures = excluded.failures, "
                "locked_until = excluded.locked_until",
                (key, failures, locked_until),
            )
        return locked_until > 0

    def reset(self, username: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM login_failures WHERE username = ?", (self._key(username),))
