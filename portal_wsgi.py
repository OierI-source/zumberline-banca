"""
portal_wsgi.py — Punto de entrada WSGI del portal corporativo.
    waitress-serve --host=127.0.0.1 --port=8010 portal_wsgi:app
"""
from portal import create_portal_app

app = create_portal_app()
