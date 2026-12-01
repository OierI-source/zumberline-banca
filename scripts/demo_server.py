"""
=============================================================================
 scripts/demo_server.py — DEMO VISUAL CON EL BANCO SIMULADO (solo desarrollo)
-----------------------------------------------------------------------------
   python -m scripts.demo_server      ->  http://127.0.0.1:8001

 Arranca la app con datos de ejemplo en memoria (tests/fakes.py) para poder
 enseñar la interfaz SIN credenciales de MKD Fintech ni conexión a internet.
 Se niega a arrancar si APP_ENV no es "development".
=============================================================================
"""
from __future__ import annotations

import os
import sys

from dotenv import load_dotenv
from waitress import serve

from tests.fakes import FakeMKDClient
from zumberline import PROJECT_ROOT, create_app
from zumberline.config import load_settings

load_dotenv(PROJECT_ROOT / ".env")
settings = load_settings()
if settings.env != "development":
    sys.exit("La demo con datos simulados solo puede ejecutarse con APP_ENV=development")

app = create_app(settings, mkd_client=FakeMKDClient())

if __name__ == "__main__":
    serve(app, host="127.0.0.1", port=int(os.environ.get("DEMO_PORT", "8001")), ident="")
