"""
=============================================================================
 zumberline/mkd/exceptions.py — ERRORES DE LA INTEGRACIÓN CON MKD FINTECH
-----------------------------------------------------------------------------
 QUÉ HACE
   Jerarquía de excepciones propia para traducir los códigos HTTP de la API
   (401, 403, 404, 422, 5xx, timeouts...) a errores con significado.

 POR QUÉ
   * Las vistas NUNCA muestran al usuario el error técnico original
     (evita filtrar información interna -> OWASP 2025 A10 "Mishandling of
     Exceptional Conditions" y A02 "Security Misconfiguration").
   * Teoría (Web Services Seguridad, p.124-125): "mensajes de error
     genéricos" y "códigos de estado HTTP adecuados".
   * `user_message` es el texto seguro para la interfaz; el detalle técnico
     sólo va al log del servidor.

 DÓNDE SE CAPTURAN
   zumberline/web/errors.py (manejador global de MKDError).

 RA: PPS RA3 (herencia y excepciones propias), RA6 (gestión de errores)
=============================================================================
"""
from __future__ import annotations

from typing import Any


class MKDError(Exception):
    """Error base de la integración con la API de MKD Fintech."""

    user_message = "No se ha podido completar la operación con el banco. Inténtalo de nuevo."
    http_status = 502  # Código que devolverá NUESTRA app al navegador

    def __init__(
        self,
        technical_message: str,
        *,
        status_code: int | None = None,
        request_id: str | None = None,
        details: Any = None,
    ) -> None:
        super().__init__(technical_message)
        self.status_code = status_code   # código devuelto por la API de MKD
        self.request_id = request_id     # cabecera x-request-id (trazabilidad)
        self.details = details


class MKDConfigurationError(MKDError):
    """Faltan credenciales o la URL de la API no es segura."""

    user_message = "El servicio bancario no está configurado. Contacta con el administrador."
    http_status = 503


class MKDAuthenticationError(MKDError):
    """401: credenciales de grupo (client_id/secret) inválidas o token caducado."""

    user_message = "La conexión con el banco ha sido rechazada. Contacta con el administrador."
    http_status = 502


class MKDPermissionError(MKDError):
    """403: el token del grupo no tiene el 'scope' necesario para la operación."""

    user_message = "El banco no permite esta operación a vuestra empresa."
    http_status = 403


class MKDNotFoundError(MKDError):
    """404: el recurso no existe o pertenece a otro grupo."""

    user_message = "El elemento solicitado no existe."
    http_status = 404


class MKDValidationError(MKDError):
    """422: la API ha rechazado los datos enviados."""

    user_message = "El banco ha rechazado los datos de la operación. Revisa los valores introducidos."
    http_status = 422

    def field_messages(self) -> list[str]:
        """Mensajes legibles a partir del detalle de validación de la API."""
        if not isinstance(self.details, list):
            return [str(self.details)] if self.details else []
        messages = []
        for item in self.details:
            if isinstance(item, dict):
                location = ".".join(str(p) for p in item.get("loc", [])[1:]) or "dato"
                messages.append(f"{location}: {item.get('msg', 'valor no válido')}")
        return messages


class MKDConflictError(MKDError):
    """409 / 400: operación no permitida por el estado actual (p. ej. tarjeta ya revocada)."""

    user_message = "La operación no es posible en el estado actual del elemento."
    http_status = 409


class MKDRateLimitError(MKDError):
    """429: demasiadas peticiones a la API."""

    user_message = "El banco está recibiendo demasiadas peticiones. Espera unos segundos."
    http_status = 429


class MKDUnavailableError(MKDError):
    """5xx, timeout o error de red."""

    user_message = "El servicio bancario no está disponible en este momento."
    http_status = 503
