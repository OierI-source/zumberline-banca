"""
=============================================================================
 zumberline/crypto/signing.py — FIRMA DIGITAL RSA-PSS DE INFORMES
-----------------------------------------------------------------------------
 QUÉ HACE
   Firma digitalmente los informes exportados (CSV de movimientos y del
   registro de auditoría). Quien reciba el informe puede comprobar con la
   CLAVE PÚBLICA que no se ha modificado ni un carácter.

 TEORÍA (Criptografía asimétrica p.148-151, WS Seguridad p.128)
   * "Para firmar un mensaje se cifra con la clave PRIVADA y los
     destinatarios lo comprueban con la clave PÚBLICA".
   * "Firmas digitales para verificar la integridad y evitar que los
     mensajes sean alterados durante la transmisión".
   * RSA con clave de 3072 bits (la teoría cita 1024/2048/4096; 1024 ya
     NO es segura y 3072 equivale a ~128 bits de seguridad, NIST SP 800-57).
   * Esquema de relleno PSS + SHA-256 (el recomendado frente a PKCS#1 v1.5).

 COMPROBAR UNA FIRMA A MANO (para la defensa):
   openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:-1 \
           -verify clave_publica.pem -signature informe.csv.sig informe.csv

 RA: PPS RA6/RA8, Bastionado RA5
=============================================================================
"""
from __future__ import annotations

import logging
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

logger = logging.getLogger(__name__)

RSA_KEY_BITS = 3072
RSA_PUBLIC_EXPONENT = 65537
PRIVATE_KEY_FILE_MODE = 0o600   # solo el propietario puede leer la clave (teoría: permisos de ficheros)

_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


class ReportSigner:
    """Firma y verifica documentos con RSA-PSS/SHA-256."""

    def __init__(self, private_key: rsa.RSAPrivateKey) -> None:
        if private_key.key_size < RSA_KEY_BITS:
            raise ValueError(f"La clave RSA debe tener al menos {RSA_KEY_BITS} bits")
        self._private_key = private_key

    # ---- Carga / creación de la clave --------------------------------
    @classmethod
    def load_or_create(cls, path: str | Path, password: str | None = None, *, allow_create: bool) -> "ReportSigner":
        """
        Carga la clave privada PEM. Si no existe y `allow_create` es True
        (solo desarrollo), la genera y la guarda con permisos 600.
        """
        key_path = Path(path)
        secret = password.encode("utf-8") if password else None
        if key_path.exists():
            private_key = serialization.load_pem_private_key(key_path.read_bytes(), password=secret)
            if not isinstance(private_key, rsa.RSAPrivateKey):
                raise ValueError("La clave de firma debe ser RSA")
            return cls(private_key)
        if not allow_create:
            raise FileNotFoundError(f"No existe la clave de firma de informes: {key_path}")
        signer = cls(rsa.generate_private_key(public_exponent=RSA_PUBLIC_EXPONENT, key_size=RSA_KEY_BITS))
        signer.save_private_key(key_path, password)
        logger.warning("Generada clave RSA de firma de informes en %s (solo desarrollo)", key_path)
        return signer

    def save_private_key(self, path: Path, password: str | None = None) -> None:
        encryption: serialization.KeySerializationEncryption = (
            serialization.BestAvailableEncryption(password.encode("utf-8"))
            if password
            else serialization.NoEncryption()
        )
        pem = self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption,
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        # Se crea directamente con permisos restringidos (sin ventana de exposición)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, PRIVATE_KEY_FILE_MODE)
        with os.fdopen(fd, "wb") as handle:
            handle.write(pem)

    # ---- Firma / verificación ----------------------------------------
    def sign(self, data: bytes) -> bytes:
        return self._private_key.sign(data, _PSS, hashes.SHA256())

    def public_key_pem(self) -> bytes:
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    @staticmethod
    def verify(public_key_pem: bytes, data: bytes, signature: bytes) -> bool:
        public_key = serialization.load_pem_public_key(public_key_pem)
        if not isinstance(public_key, rsa.RSAPublicKey):
            return False
        try:
            public_key.verify(signature, data, _PSS, hashes.SHA256())
            return True
        except InvalidSignature:
            return False
