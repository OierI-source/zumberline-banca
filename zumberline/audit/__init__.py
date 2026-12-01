"""
zumberline/audit — Trazabilidad e integridad.

  audit_log.py -> AuditLog: registro en SQLite con cadena HMAC + detalles cifrados AES-GCM
  recorder.py  -> record_event(): atajo para registrar desde vistas y servicios
"""
from .audit_log import AuditAction, AuditEvent, AuditLog, AuditOutcome, ChainVerification

__all__ = ["AuditAction", "AuditEvent", "AuditLog", "AuditOutcome", "ChainVerification"]
