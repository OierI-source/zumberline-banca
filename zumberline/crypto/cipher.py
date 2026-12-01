"""
=============================================================================
 zumberline/crypto/cipher.py — CIFRADO SIMÉTRICO AES-256-GCM
-----------------------------------------------------------------------------
 QUÉ HACE
   Cifra/descifra textos (datos personales del registro de auditoría:
   IP, navegador, detalles) para que estén protegidos "en reposo".

 TEORÍA (Criptografía simétrica p.140-146, Web Services Seguridad p.119)
   * "Cifrar todos los datos sensibles en reposo y en tránsito".
   * Cifrado simétrico: la MISMA clave cifra y descifra; es rápido.
   * Algoritmo elegido: AES con clave de 256 bits.
   * MODO: usamos GCM y NO ECB (el del ejemplo de clase). Motivo:
       - ECB cifra igual dos bloques iguales -> revela patrones.
       - GCM usa un nonce aleatorio distinto en cada cifrado y además
         AUTENTICA el contenido (detecta si alguien lo ha modificado).
         Así cubrimos la carencia que indica la teoría: "el cifrado
         simétrico no proporciona autenticación".

 FORMATO GUARDADO:  "v1:" + base64( nonce(12 bytes) | texto cifrado | tag(16) )

 HSM (teoría p.132-138): en producción la clave no debería estar en una
 variable de entorno sino en un HSM/KMS. Por eso la clase recibe la clave
 desde fuera: cambiar de origen de clave no obliga a tocar esta clase.

 RA: Bastionado RA5 (credenciales/secretos), PPS RA6
=============================================================================
"""
from __future__ import annotations

import base64
import binascii
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_BYTES = 32      # 256 bits
NONCE_BYTES = 12    # tamaño de nonce recomendado para GCM (NIST SP 800-38D)
FORMAT_PREFIX = "v1:"


class DecryptionError(ValueError):
    """El texto cifrado está corrupto, ha sido manipulado o la clave no es la correcta."""


class FieldCipher:
    """Cifrado autenticado de campos de texto con AES-256-GCM."""

    def __init__(self, key: bytes) -> None:
        if len(key) != KEY_BYTES:
            raise ValueError("La clave AES debe tener exactamente 32 bytes (256 bits)")
        self._aesgcm = AESGCM(key)

    @classmethod
    def from_base64(cls, encoded_key: str) -> "FieldCipher":
        return cls(base64.b64decode(encoded_key, validate=True))

    def encrypt(self, plaintext: str, associated_data: bytes = b"") -> str:
        """
        `associated_data` (AAD) no se cifra pero queda AUTENTICADO: si se
        mueve un texto cifrado a otro registro, el descifrado falla.
        """
        nonce = os.urandom(NONCE_BYTES)  # NUNCA se reutiliza un nonce con la misma clave
        ciphertext = self._aesgcm.encrypt(nonce, plaintext.encode("utf-8"), associated_data)
        return FORMAT_PREFIX + base64.b64encode(nonce + ciphertext).decode("ascii")

    def decrypt(self, token: str, associated_data: bytes = b"") -> str:
        if not token.startswith(FORMAT_PREFIX):
            raise DecryptionError("Formato de cifrado desconocido")
        try:
            raw = base64.b64decode(token[len(FORMAT_PREFIX):], validate=True)
            nonce, ciphertext = raw[:NONCE_BYTES], raw[NONCE_BYTES:]
            return self._aesgcm.decrypt(nonce, ciphertext, associated_data).decode("utf-8")
        except (InvalidTag, binascii.Error, ValueError) as exc:
            raise DecryptionError("No se ha podido descifrar: dato manipulado o clave incorrecta") from exc
