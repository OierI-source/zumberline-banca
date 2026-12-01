"""
=============================================================================
 zumberline/services/reports.py — INFORMES CSV FIRMADOS DIGITALMENTE
-----------------------------------------------------------------------------
 QUÉ HACE
   1. Genera CSV seguros:
      * Neutraliza "CSV/Formula Injection": si una celda empieza por
        = + - @ (p.ej. un comercio llamado "=HYPERLINK(...)") Excel la
        ejecutaría como fórmula. Se antepone un apóstrofo.
        (OWASP 2025 A05 Injection)
      * Codificación UTF-8 con BOM para que Excel muestre bien las tildes.
   2. Empaqueta un ZIP con:
        informe.csv  +  informe.csv.sig (firma RSA-PSS)  +  clave_publica.pem
        +  COMO_VERIFICAR.txt (comando openssl)
      -> integridad verificable por cualquiera (teoría asimétrica p.149).
=============================================================================
"""
from __future__ import annotations

import csv
import io
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Sequence

from ..crypto.signing import ReportSigner

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

VERIFY_INSTRUCTIONS = """Informe generado por Zumberline Finanzas y firmado digitalmente (RSA-PSS 3072 / SHA-256).

Para comprobar que el fichero NO ha sido modificado:

  openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:-1 \\
      -verify clave_publica.pem -signature {name}.sig {name}

Resultado esperado: "Verified OK"
"""


@dataclass(frozen=True)
class SignedReport:
    filename: str
    content: bytes      # el ZIP completo


def sanitize_cell(value: object) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(FORMULA_PREFIXES) else text


def build_csv(headers: Sequence[str], rows: Iterable[Sequence[object]]) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=";", quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
    writer.writerow(headers)
    for row in rows:
        writer.writerow([sanitize_cell(cell) for cell in row])
    return buffer.getvalue().encode("utf-8-sig")


def package_signed_report(base_name: str, csv_bytes: bytes, signer: ReportSigner) -> SignedReport:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    csv_name = f"{base_name}_{stamp}.csv"
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(csv_name, csv_bytes)
        zf.writestr(f"{csv_name}.sig", signer.sign(csv_bytes))
        zf.writestr("clave_publica.pem", signer.public_key_pem())
        zf.writestr("COMO_VERIFICAR.txt", VERIFY_INSTRUCTIONS.format(name=csv_name))
    return SignedReport(filename=f"{base_name}_{stamp}.zip", content=archive.getvalue())
