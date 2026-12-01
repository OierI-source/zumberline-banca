"""
=============================================================================
 zumberline/crypto/keys.py — GENERADOR DE CLAVES Y SECRETOS
-----------------------------------------------------------------------------
 USO
   python -m zumberline.crypto.keys            -> imprime secretos para el .env
   python -m zumberline.crypto.keys --rsa RUTA -> genera la clave RSA de firma

 Los secretos se generan con `secrets` (CSPRNG del sistema operativo),
 nunca con `random`, que es predecible.

 RA: Bastionado RA5 (administración de credenciales)
=============================================================================
"""
from __future__ import annotations

import argparse
import base64
import getpass
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa

from .cipher import KEY_BYTES
from .signing import RSA_KEY_BITS, RSA_PUBLIC_EXPONENT, ReportSigner

SECRET_TOKEN_BYTES = 48


def generate_env_secrets() -> dict[str, str]:
    return {
        "SECRET_KEY": secrets.token_urlsafe(SECRET_TOKEN_BYTES),
        "AUDIT_HMAC_KEY": secrets.token_urlsafe(SECRET_TOKEN_BYTES),
        "DATA_ENCRYPTION_KEY": base64.b64encode(secrets.token_bytes(KEY_BYTES)).decode("ascii"),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Genera secretos y claves de Zumberline")
    parser.add_argument("--rsa", metavar="RUTA", help="Genera una clave RSA de firma en RUTA (PEM)")
    parser.add_argument("--password", action="store_true", help="Protege la clave RSA con contraseña")
    args = parser.parse_args()

    if args.rsa:
        password = getpass.getpass("Contraseña para la clave RSA: ") if args.password else ""
        signer = ReportSigner(rsa.generate_private_key(public_exponent=RSA_PUBLIC_EXPONENT, key_size=RSA_KEY_BITS))
        path = Path(args.rsa)
        signer.save_private_key(path, password)
        path.with_suffix(".pub.pem").write_bytes(signer.public_key_pem())
        print(f"Clave privada: {path}\nClave pública: {path.with_suffix('.pub.pem')}")  # noqa: T201 (CLI)
        return

    print("# Copia estas líneas en tu fichero .env (NO las subas a git)")  # noqa: T201 (CLI)
    for name, value in generate_env_secrets().items():
        print(f"{name}={value}")  # noqa: T201 (CLI)


if __name__ == "__main__":
    main()
