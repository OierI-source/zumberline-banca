"""
=============================================================================
 run.py — ARRANQUE EN LOCAL (desarrollo / demo)
-----------------------------------------------------------------------------
   python run.py          ->  http://127.0.0.1:8000

 Usa waitress (servidor WSGI de producción) incluso en local, en lugar del
 servidor de desarrollo de Flask: nunca se expone el depurador interactivo
 (que permitiría ejecutar código Python desde el navegador).
 Escucha SOLO en 127.0.0.1 (no accesible desde otras máquinas de la red).
=============================================================================
"""
from __future__ import annotations

import logging
import os

from waitress import serve

from zumberline import create_app

HOST = os.environ.get("APP_HOST", "127.0.0.1")
PORT = int(os.environ.get("APP_PORT", "8000"))

app = create_app()

if __name__ == "__main__":
    logging.getLogger(__name__).warning("Zumberline Finanzas escuchando en http://%s:%s", HOST, PORT)
    serve(app, host=HOST, port=PORT, ident="", threads=8)  # ident="" -> sin cabecera Server
