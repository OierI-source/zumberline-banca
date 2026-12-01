/* ==========================================================================
   ZUMBERLINE FINANZAS — Comportamiento de la interfaz
   --------------------------------------------------------------------------
   * Fichero externo (CSP "script-src 'self'": no hay JavaScript en línea).
   * No maneja datos sensibles ni tokens: la seguridad está en el servidor.
   ========================================================================== */
(function () {
  "use strict";

  // Menú lateral en móvil
  var sidebar = document.querySelector("[data-sidebar]");
  document.querySelectorAll("[data-toggle-sidebar]").forEach(function (button) {
    button.addEventListener("click", function () {
      if (!sidebar) return;
      var open = sidebar.classList.toggle("is-open");
      button.setAttribute("aria-expanded", open ? "true" : "false");
    });
  });

  // Confirmación antes de operaciones irreversibles (revocar, confirmar alerta...)
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.getAttribute("data-confirm"))) {
        event.preventDefault();
      }
    });
  });

  // Evitar doble envío de formularios (doble creación de tarjetas)
  document.querySelectorAll("form[method='post']").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (event.defaultPrevented) return;
      form.querySelectorAll("button[type='submit']").forEach(function (button) {
        window.setTimeout(function () { button.disabled = true; }, 0);
      });
    });
  });

  // Mensajes flash: cierre manual y automático
  function hideFlash(flash) {
    flash.classList.add("is-hiding");
    window.setTimeout(function () { flash.remove(); }, 300);
  }
  document.querySelectorAll(".flash").forEach(function (flash) {
    var close = flash.querySelector(".flash-close");
    if (close) close.addEventListener("click", function () { hideFlash(flash); });
    if (flash.classList.contains("flash-success")) {
      window.setTimeout(function () { hideFlash(flash); }, 6000);
    }
  });

  // Aviso de caducidad de sesión por inactividad
  var body = document.body;
  var idleMinutes = parseInt(body.getAttribute("data-session-idle") || "0", 10);
  var toast = document.querySelector("[data-session-toast]");
  if (idleMinutes > 1 && toast) {
    var warnAt = (idleMinutes - 1) * 60 * 1000;
    var expireAt = idleMinutes * 60 * 1000;
    window.setTimeout(function () { toast.hidden = false; }, warnAt);
    window.setTimeout(function () { window.location.assign(body.getAttribute("data-login-url") || "/login"); }, expireAt);
  }
})();
