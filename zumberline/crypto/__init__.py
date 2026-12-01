"""
zumberline/crypto — Criptografía aplicada (teoría p.132-151).

  cipher.py   -> AES-256-GCM: cifrado simétrico de datos personales en reposo
  signing.py  -> RSA-PSS 3072: firma digital de informes exportados
  keys.py     -> generador de secretos/claves (python -m zumberline.crypto.keys)

  La integridad del registro de auditoría (HMAC-SHA256) está en audit/audit_log.py
"""
from .cipher import DecryptionError, FieldCipher
from .signing import ReportSigner

__all__ = ["DecryptionError", "FieldCipher", "ReportSigner"]
