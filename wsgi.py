"""
wsgi.py — Punto de entrada WSGI para producción (Docker / detrás de nginx).
    waitress-serve --host=0.0.0.0 --port=8000 --ident= wsgi:app
"""
from zumberline import create_app

app = create_app()
