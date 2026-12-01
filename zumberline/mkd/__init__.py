"""
zumberline/mkd — Integración con el Web Service REST de MKD Fintech.

  client.py      -> MKDFintechClient (única clase que llama a la API)
  models.py      -> modelos de petición/respuesta validados (pydantic)
  exceptions.py  -> errores propios con mensaje seguro para el usuario
"""
from .client import MKDFintechClient
from .exceptions import MKDError

__all__ = ["MKDFintechClient", "MKDError"]
