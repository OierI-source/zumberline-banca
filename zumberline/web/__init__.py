"""
zumberline/web — Capa de presentación (vistas HTTP / blueprints).

  dashboard.py     -> /            panel principal (+ /salud)
  cards.py         -> /tarjetas    tarjetas: listar, crear, revocar, compra, desbloqueo
  transactions.py  -> /movimientos movimientos: filtrar, detalle, exportar firmado
  alerts.py        -> /alertas     alertas de fraude: listar, detalle, confirmar
  audit.py         -> /auditoria   registro de auditoría e integridad
  forms.py         -> formularios con validación y CSRF
  presenters.py    -> formato de importes/fechas/estados en español
  errors.py        -> páginas de error genéricas y seguras
"""
