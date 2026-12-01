"""
tests/conftest.py — FIXTURES COMUNES DE PYTEST

  settings_env   -> variables de entorno de prueba (secretos aleatorios)
  fake_bank      -> FakeMKDClient (sin red)
  app / client   -> aplicación Flask en modo testing (CSRF desactivado salvo
                    en los tests que lo comprueban expresamente)
  login_as(user) -> inicia sesión con un usuario de demostración
"""
from __future__ import annotations

import base64
import secrets
from typing import Callable

import pytest
from flask import Flask
from flask.testing import FlaskClient

from zumberline import create_app
from zumberline.config import load_settings
from zumberline.extensions import limiter

from .fakes import FakeMKDClient

DEMO_PASSWORD = "Prueba-Segura-2026!"


@pytest.fixture()
def settings_env(tmp_path) -> dict[str, str]:
    return {
        "APP_ENV": "testing",
        "SECRET_KEY": secrets.token_urlsafe(48),
        "AUDIT_HMAC_KEY": secrets.token_urlsafe(48),
        "DATA_ENCRYPTION_KEY": base64.b64encode(secrets.token_bytes(32)).decode(),
        "AUTH_PROVIDERS": "dev",
        "DEV_USERS_PASSWORD": DEMO_PASSWORD,
        "AUDIT_DB_PATH": str(tmp_path / "audit.db"),
        "REPORT_SIGNING_KEY_FILE": str(tmp_path / "signing.pem"),
        "LOCKOUT_THRESHOLD": "3",
        "LOCKOUT_MINUTES": "15",
    }


@pytest.fixture()
def fake_bank() -> FakeMKDClient:
    return FakeMKDClient()


@pytest.fixture()
def make_app(settings_env, fake_bank, tmp_path, monkeypatch) -> Callable[..., Flask]:
    # La base de datos de sesiones/bloqueos también va al directorio temporal
    monkeypatch.setattr("zumberline.PROJECT_ROOT", tmp_path)

    def factory(*, csrf: bool = False, **overrides: str) -> Flask:
        settings = load_settings({**settings_env, **overrides})
        app = create_app(settings, mkd_client=fake_bank)
        app.config["WTF_CSRF_ENABLED"] = csrf
        limiter.reset()
        return app

    return factory


@pytest.fixture()
def app(make_app) -> Flask:
    return make_app()


@pytest.fixture()
def client(app) -> FlaskClient:
    return app.test_client()


@pytest.fixture()
def login_as(client) -> Callable[[str], FlaskClient]:
    def _login(username: str) -> FlaskClient:
        response = client.post("/login", data={"username": username, "password": DEMO_PASSWORD})
        assert response.status_code == 302, f"login de {username} falló"
        return client

    return _login
