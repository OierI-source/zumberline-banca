# Zumberline Finanzas

Aplicación de gestión financiera del **grupo Zumberline** (Reto 3 · Identity Management Development), integrada con la API de **MKD Fintech**, con **LDAP**, **SSO (Keycloak/OIDC)** y control de acceso por roles.

📄 **Informe completo (qué hace la app, cómo y por qué):** [docs/INFORME_APP_FINANCIERA.md](docs/INFORME_APP_FINANCIERA.md)

## Arranque rápido

```powershell
# 1. Entorno (una sola vez)
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt

# 2. Configuración: copiar .env.example a .env y generar secretos
.venv\Scripts\python -m zumberline.crypto.keys

# 3a. Demo con banco simulado (sin credenciales)  -> http://127.0.0.1:8001
.venv\Scripts\python -m scripts.demo_server

# 3b. Contra MKD Fintech (MKD_CLIENT_ID / MKD_CLIENT_SECRET en .env) -> http://127.0.0.1:8000
.venv\Scripts\python run.py
```

## Calidad y seguridad

```powershell
.venv\Scripts\python -m pytest --cov=zumberline      # 114 pruebas, cobertura 89 %
.venv\Scripts\python -m bandit -r zumberline -q      # análisis estático
.venv\Scripts\python -m pip_audit -r requirements.txt # dependencias vulnerables
```

## Estructura

```
zumberline/   código de la app (mkd, auth, security, crypto, audit, services, web)
tests/        pruebas automáticas
deploy/       nginx, LDAP (LDIF) y certificados del laboratorio
docs/         informe técnico
```
