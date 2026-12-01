"""
zumberline/auth — Gestión de identidades: autenticación y sesión.

  user.py       -> AuthenticatedUser (identidad corporativa común)
  providers/    -> LDAP, SSO (Keycloak/OIDC) y usuarios de demo
  session.py    -> sesión, timeouts, @login_required, @require_permission
  store.py      -> sesiones revocables + bloqueo de cuentas (SQLite)
  routes.py     -> /login, /sso/login, /sso/callback, /logout
"""
