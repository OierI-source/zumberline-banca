# Informe técnico — Zumberline Finanzas

**Reto 3 · Identity Management Development · Grupo Zumberline**
Aplicación de gestión financiera integrada con la API de **MKD Fintech**, con **LDAP**, **Single Sign-On**, control de acceso por roles y medidas de seguridad alineadas con **OWASP Top 10 2025** y con la teoría del reto.

---

## Índice

0. Resumen en un minuto
1. Qué pide el reto y dónde lo cumple la app
2. Tecnología elegida y por qué
3. Arquitectura: cómo está montada
4. Mapa del código: qué hay en cada archivo
5. Funcionalidades pantalla por pantalla
6. Integración con la API de MKD Fintech (Web Services)
7. Gestión de identidades: LDAP, SSO e identidad común
8. Autorización: roles, permisos y nivel de autorización
9. Medidas de seguridad, una por una
10. Criptografía aplicada
11. Auditoría y trazabilidad
12. Pruebas y análisis de seguridad
13. Despliegue seguro (Docker, nginx, LDAP, Keycloak, CI)
14. Cómo arrancar la aplicación
15. Correspondencia con la rúbrica (RA → evidencia)
16. Trazabilidad con la teoría
17. Estado actual, limitaciones y siguientes pasos
18. Preguntas probables en la defensa

---

## 0. Resumen en un minuto

- **Qué es:** una aplicación web para que la empresa gestione sus **tarjetas corporativas** (principal y virtuales), consulte **movimientos**, revise **alertas de fraude** y lleve un **registro de auditoría** de todo lo que se hace.
- **Con quién habla:** con el banco simulado **MKD Fintech** (`https://banco.passerlabs.com/api/v1`), a través de su API REST.
- **Cómo entra la gente:** con su **identidad corporativa**: usuario y contraseña del **directorio LDAP**, o **SSO** con **Keycloak**, que también usa ese LDAP. Así, la misma identidad sirve para esta app y para la de Calidad.
- **Qué puede hacer cada uno:** depende de su **rol** (Administración, Operador de tarjetas, Analista de riesgos, Consulta o Auditoría). **Tener usuario no da acceso a todo:** sin un grupo autorizado no se entra, y cada rol solo ve y hace lo suyo.
- **Seguridad:** HTTPS obligatorio, CSRF, cabeceras de seguridad, bloqueo de cuentas, sesiones revocables, validación de entradas y respuestas, cifrado **AES-256-GCM**, firma **RSA-PSS**, auditoría encadenada con **HMAC** y errores sin detalles internos.
- **Calidad:** **114 pruebas automáticas** (todas en verde) con un **89 % de cobertura**, **bandit** sin incidencias y **pip-audit** sin vulnerabilidades conocidas.

---

## 1. Qué pide el reto y dónde lo cumple la app

| Lo que pide el enunciado | Cómo lo cumple la app | Dónde está |
|---|---|---|
| Desarrollar una aplicación de gestión financiera propia | App web completa en Python/Flask | `zumberline/` |
| Integrar mediante Web Services/API las operaciones de MKD Fintech | Cliente REST con las **13 operaciones** de la API | `zumberline/mkd/client.py` |
| Consultar información y movimientos | Panel, listado de tarjetas, movimientos con filtros y detalle | `web/dashboard.py`, `web/cards.py`, `web/transactions.py` |
| Gestionar tarjetas virtuales de varios usos y de un solo uso | Crear (permanente / un solo uso), revocar, simular compra y pedir desbloqueo | `services/card_service.py` |
| Operaciones según permisos | RBAC con 5 roles y 12 permisos, más el *scope* del banco | `security/rbac.py` |
| Mecanismos de autenticación y autorización | Login LDAP, SSO OIDC, sesión, roles y decoradores de permiso | `auth/`, `security/` |
| Usar **LDAP** para la gestión de identidades | Proveedor LDAP *search & bind* con grupos → roles | `auth/providers/ldap_provider.py` |
| Incorporar **Single Sign-On** | OpenID Connect con Keycloak (federado con el mismo LDAP) | `auth/providers/oidc_provider.py` |
| Identidad corporativa común para Calidad y Finanzas | Un único directorio LDAP y un único realm de Keycloak para ambas apps | `deploy/ldap/01-estructura.ldif` |
| "Identidad válida ≠ acceso a todo" | Sin grupo autorizado no se entra; cada rol tiene solo sus permisos | `security/rbac.py`, usuario `intruso` |
| Medidas proporcionales a los riesgos y recomendaciones OWASP | Ver apartados 9 a 11 | Todo el proyecto |
| Documentar, aportar evidencias y validar con pruebas | Este informe, comentarios en el código y 114 tests | `docs/`, `tests/` |

---

## 2. Tecnología elegida y por qué

| Pieza | Elección | Motivo |
|---|---|---|
| Lenguaje | **Python 3.12** | Estaba instalado, es legible para explicarlo en la defensa y facilita mostrar POO (RA1-RA3). |
| Framework web | **Flask 3** | Ligero: cada pieza de seguridad se añade a mano y se puede explicar (nada "mágico"). |
| Patrón | **Server-Side Rendering + Backend-for-Frontend** | El navegador **nunca** ve el token ni las credenciales del banco: todo pasa por nuestro servidor. |
| Formularios / CSRF | **Flask-WTF / WTForms** | Token CSRF automático y validación de cada campo en el servidor. |
| Validación de datos | **pydantic 2** | Valida las peticiones y **también las respuestas** del banco (teoría REST, p. 110). |
| HTTP | **requests** | Cliente HTTP estándar, con *timeouts* y sin seguir redirecciones. |
| LDAP | **ldap3** | Librería LDAP pura en Python, con TLS y modo simulado para pruebas. |
| SSO | **Authlib** (OpenID Connect) | Gestiona PKCE, *state*, *nonce* y la firma del JWT de Keycloak. |
| Criptografía | **cryptography** | AES-GCM, RSA-PSS y gestión de claves PEM. |
| Límite de peticiones | **Flask-Limiter** | *Rate limiting* por IP (teoría WS Seguridad, p. 121). |
| Servidor | **waitress** | Servidor WSGI de producción; nunca se expone el depurador de Flask. |
| Interfaz | HTML + CSS + JS propios | Sin librerías externas: permite una **CSP estricta** (`script-src 'self'`). Los gráficos son **SVG generados en el servidor**. |
| Pruebas | **pytest**, pytest-cov, responses | Pruebas unitarias, de integración y de seguridad. |
| Análisis | **bandit**, **pip-audit** | SAST del código y CVE de las dependencias. |
| Despliegue | **Docker**, docker-compose, **nginx**, OpenLDAP, Keycloak, GitHub Actions | Despliegue reproducible y automatizado (RA8). |

---

## 3. Arquitectura: cómo está montada

### 3.1 Capas

```
┌──────────────────────────────────────────────────────────────────────┐
│ NAVEGADOR  (HTML + CSS + un JS mínimo; nunca recibe tokens del banco)│
└───────────────▲──────────────────────────────────────────────────────┘
                │ HTTPS (cookie de sesión HttpOnly + Secure + SameSite)
┌───────────────┴──────────────────────────────────────────────────────┐
│ nginx (TLS 1.2/1.3, HSTS, rate limit, solo GET/POST/HEAD)            │
└───────────────▲──────────────────────────────────────────────────────┘
┌───────────────┴──────────────────────────────────────────────────────┐
│ ZUMBERLINE FINANZAS (Flask + waitress)                               │
│                                                                      │
│  web/        Vistas: reciben la petición, validan el formulario      │
│     │         y comprueban el permiso (1.ª barrera)                  │
│     ▼                                                                │
│  services/   Reglas de negocio: permiso + scope (2.ª barrera),       │
│     │         nivel de autorización, auditoría                       │
│     ▼                                                                │
│  mkd/        Cliente REST del banco: token, HTTPS, timeouts,         │
│               validación de respuestas, errores                      │
│                                                                      │
│  auth/       LDAP · SSO · sesión · bloqueo de cuentas                │
│  security/   RBAC · cabeceras HTTP                                   │
│  crypto/     AES-256-GCM · RSA-PSS · generador de claves             │
│  audit/      Registro de auditoría encadenado con HMAC               │
└──────┬───────────────────┬───────────────────┬───────────────────────┘
       │ HTTPS + Bearer    │ LDAP + TLS        │ OIDC (HTTPS)
       ▼                   ▼                   ▼
  MKD Fintech API      OpenLDAP / AD        Keycloak (SSO) ──► mismo LDAP
```

### 3.2 Recorrido de una petición (ejemplo: "crear tarjeta virtual")

1. El usuario rellena el formulario de `/tarjetas/nueva` y pulsa **Emitir tarjeta**.
2. **nginx** comprueba el método, el tamaño y el *rate limit*, y la reenvía a la app.
3. `before_request`:
   - asigna un **X-Request-ID** a la petición,
   - comprueba en el servidor que la **sesión sigue viva** (`auth/session.py` + `auth/store.py`),
   - deja el usuario en `g.user`.
4. El decorador **`@require_permission(CARDS_CREATE)`** comprueba el rol (1.ª barrera). Si no lo tiene: **403** y evento `ACCESS_DENIED` en la auditoría.
5. **Flask-WTF** comprueba el **token CSRF** y valida cada campo: límite entre 0,01 y 5.000, días entre 1 y 1095, MCC de 4 dígitos…
6. Se crea un `VirtualCardRequest` (pydantic), que vuelve a validar los datos.
7. `CardService.create_virtual_card()`:
   - comprueba de nuevo el permiso y además el **scope `cards:write`** que el banco concede (2.ª barrera),
   - comprueba el **nivel de autorización**: un operador no puede pasar de 1.000 €.
8. `MKDFintechClient` obtiene (o reutiliza) el **token Bearer** y hace `POST /cards/virtual` por **HTTPS**, con *timeout* y sin seguir redirecciones.
9. Se valida la **respuesta** del banco con el modelo `Card`.
10. Se escribe el evento `CARD_CREATE` en la **auditoría**: cifrado y encadenado con HMAC.
11. Se redirige al detalle de la nueva tarjeta (patrón *Post/Redirect/Get*: recargar la página no crea otra tarjeta).
12. `after_request` añade las **cabeceras de seguridad** (CSP, X-Frame-Options, no-store…).

---

## 4. Mapa del código: qué hay en cada archivo

> Todos los archivos empiezan con una **cabecera** que explica qué hacen, por qué, qué teoría aplican y a qué RA corresponden. Si en la defensa os preguntan "¿dónde está X?", buscad en esta tabla.

### 4.1 Raíz del proyecto (`APP BANCARIA/`)

| Archivo | Para qué sirve |
|---|---|
| `run.py` | Arranca la app en local (`python run.py` → http://127.0.0.1:8000) con waitress. |
| `wsgi.py` | Punto de entrada para producción (Docker). |
| `requirements.txt` / `requirements-dev.txt` | Dependencias con **versiones fijadas** (cadena de suministro). |
| `.env.example` | Plantilla de configuración **sin secretos**. El `.env` real no se sube a git. |
| `.gitignore` / `.dockerignore` | Impiden que `.env`, las claves `.pem` y las bases `.db` acaben en git o en la imagen Docker. |
| `pyproject.toml` | Configuración de pytest, cobertura (mínimo 80 %) y bandit. |
| `Dockerfile` | Imagen de producción: usuario no root, sin caché y con *healthcheck*. |
| `docker-compose.yml` | Entorno completo: nginx + app + OpenLDAP + Keycloak, con redes aisladas. |
| `.github/workflows/ci.yml` | Integración continua: tests, bandit, pip-audit y build de Docker. |
| `scripts/demo_server.py` | Demo con datos simulados (solo desarrollo), para enseñar la interfaz sin el banco. |

### 4.2 Paquete `zumberline/`

| Archivo | Qué hace |
|---|---|
| `__init__.py` | **`create_app()`**: monta toda la app en orden (configuración → cookies → CSRF/rate limit → servicios → hooks → cabeceras → rutas → errores). También define el **menú** filtrado por permisos. |
| `config.py` | Lee **toda** la configuración de variables de entorno y la **valida**. En producción **se niega a arrancar** si algo es inseguro (HTTP en vez de HTTPS, secretos cortos, usuarios demo, LDAP sin cifrar…). |
| `extensions.py` | CSRF, *rate limiter* y el **contenedor de dependencias** (`Container`), que permite cambiar el banco real por uno simulado en los tests. |

**`mkd/` — integración con el banco**

| Archivo | Qué hace |
|---|---|
| `client.py` | `MKDFintechClient`: la **única** clase que llama a la API. Gestiona el token, HTTPS, *timeouts*, el reintento ante un 401, la validación de respuestas y el registro de cada llamada. |
| `models.py` | Modelos inmutables de **respuesta** (`Card`, `Transaction`, `Alert`, `GroupIdentity`, `AccessToken`) y de **petición** (`VirtualCardRequest`, `PurchaseAuthorizationRequest`, `UnblockRequest`, filtros). Los importes usan `Decimal`. |
| `exceptions.py` | Jerarquía de errores (`MKDAuthenticationError`, `MKDNotFoundError`…), cada uno con un **mensaje seguro** para el usuario. |

**`auth/` — identidades**

| Archivo | Qué hace |
|---|---|
| `user.py` | `AuthenticatedUser`: la identidad corporativa común (inmutable). Sabe sus roles, permisos y límite. |
| `providers/base.py` | Clase **abstracta** `PasswordAuthProvider`, errores genéricos y validación del formato de usuario y contraseña. |
| `providers/ldap_provider.py` | Login contra **LDAP** (*search & bind*) con TLS y protección contra inyección LDAP. |
| `providers/oidc_provider.py` | **SSO** con Keycloak (OpenID Connect + PKCE). Traduce los grupos o roles del token a roles de la app. |
| `providers/dev_provider.py` | Usuarios de demostración (uno por rol y un "intruso"). **Prohibido en producción.** |
| `session.py` | Carga el usuario en cada petición, *login/logout*, caducidad de sesión y decoradores `@login_required` y `@require_permission`. Evita *open redirect*. |
| `store.py` | SQLite `instance/security.db`: **sesiones revocables** en el servidor y **bloqueo de cuentas** tras N fallos. |
| `routes.py` | Pantallas `/login`, `/sso/login`, `/sso/callback` y `/logout`. |

**`security/`**

| Archivo | Qué hace |
|---|---|
| `rbac.py` | **Tabla de roles y permisos**, límites por rol, *scopes* del banco por permiso y traducción grupo → rol. |
| `headers.py` | **Cabeceras HTTP** de seguridad en cada respuesta. |

**`crypto/`**

| Archivo | Qué hace |
|---|---|
| `cipher.py` | `FieldCipher`: cifrado **AES-256-GCM** de los datos personales de la auditoría. |
| `signing.py` | `ReportSigner`: firma **RSA-PSS 3072 / SHA-256** de los informes exportados. |
| `keys.py` | Generador de secretos y claves: `python -m zumberline.crypto.keys`. |

**`audit/`**

| Archivo | Qué hace |
|---|---|
| `audit_log.py` | `AuditLog`: registro en SQLite con **cadena HMAC** y detalles **cifrados**. Permite verificar la integridad completa. |
| `recorder.py` | `record_event()`: atajo que añade automáticamente usuario, IP, navegador, ruta y X-Request-ID. |

**`services/` — lógica de negocio**

| Archivo | Qué hace |
|---|---|
| `base.py` | `BaseService`: **doble barrera** (permiso + *scope*) y auditoría automática de éxito o fallo. |
| `card_service.py` | Cartera de tarjetas, crear, revocar, compra, desbloqueo y movimientos de una tarjeta. |
| `transaction_service.py` | Búsqueda paginada y **exportación firmada**. |
| `alert_service.py` | Listar, detalle y confirmar alertas. |
| `dashboard_service.py` | Datos del panel: KPIs, gráfico de 14 días y distribución de riesgo. |
| `reports.py` | CSV seguro (anti *formula injection*) + ZIP firmado. |

**`web/` — pantallas**

| Archivo | Rutas |
|---|---|
| `dashboard.py` | `/` (panel) y `/salud` (estado del servicio). |
| `cards.py` | `/tarjetas`, `/tarjetas/nueva`, `/tarjetas/<id>`, `/tarjetas/<id>/revocar`, `/tarjetas/<id>/compra`, `/tarjetas/<id>/desbloqueo`. |
| `transactions.py` | `/movimientos`, `/movimientos/<id>`, `/movimientos/exportar`. |
| `alerts.py` | `/alertas`, `/alertas/<id>`, `/alertas/<id>/confirmar`. |
| `audit.py` | `/auditoria`, `/auditoria/verificar`, `/auditoria/exportar`. |
| `forms.py` | Todos los formularios con su validación. |
| `presenters.py` | Formato español (`1.234,56 €`, `18/11/2026 10:05`, hora de Madrid) y etiquetas de estado. |
| `errors.py` | Páginas de error genéricas (400/403/404/405/429/500/503) y manejo de los errores del banco. |

**`templates/` y `static/`** — interfaz: `base.html` (estructura, menú, cierre de sesión), una plantilla por pantalla, `macros/ui.html` (iconos, tarjeta bancaria, barras, paginación), `css/zumberline.css` (diseño con la paleta del logo y modo oscuro automático), `js/app.js` (menú móvil, confirmaciones, aviso de caducidad de sesión) y los logos.

### 4.3 Otros

| Carpeta | Contenido |
|---|---|
| `tests/` | 114 pruebas. `fakes.py` es el banco simulado. |
| `deploy/` | `nginx/` (proxy TLS), `ldap/` (estructura del directorio), `certs/` (script de la PKI del laboratorio). |
| `docs/` | Este informe. |

---

## 5. Funcionalidades pantalla por pantalla

### 5.1 Inicio de sesión (`/login`)

- **Diseño:** a la izquierda, el panel de marca con el logo y las tres ideas clave (identidad única, acceso por perfil y trazabilidad); a la derecha, el formulario.
- **Dos formas de entrar:**
  1. **"Entrar con SSO corporativo"** (si Keycloak está configurado): redirige a Keycloak, que autentica contra el LDAP (y puede pedir OTP/MFA) y nos devuelve al usuario ya identificado.
  2. **Usuario y contraseña**: se validan contra el **LDAP** (o contra los usuarios demo en desarrollo).
- **Qué ocurre según el resultado:**
  - **Correcto:** se abre una sesión nueva y se registra `LOGIN_SUCCESS`. Se vuelve a la página que se quería ver, solo si es una ruta interna.
  - **Usuario o contraseña incorrectos:** siempre el mismo mensaje ("Usuario o contraseña incorrectos.") y se suma un fallo.
  - **5 fallos** (configurable): **cuenta bloqueada 15 minutos**, aunque luego se ponga la contraseña buena. Se registra `LOGIN_LOCKED`.
  - **Identidad válida sin grupo autorizado:** "Tu identidad corporativa es válida, pero no tienes acceso a esta aplicación." Se registra `LOGIN_NO_ACCESS`.
  - **Demasiadas peticiones desde la misma IP:** error **429**.
- **Usuarios de demostración** (solo en desarrollo; la contraseña común está en `DEV_USERS_PASSWORD` del `.env`):

| Usuario | Nombre | Rol |
|---|---|---|
| `ana.admin` | Ana Etxeberria | Administración |
| `bruno.operador` | Bruno Garai | Operador de tarjetas |
| `carla.riesgos` | Carla Urrutia | Analista de riesgos |
| `david.consulta` | David Arana | Consulta |
| `eva.auditora` | Eva Lasa | Auditoría |
| `intruso` | Usuario sin permisos | **Ninguno** → no puede entrar |

### 5.2 Estructura común (todas las pantallas internas)

- **Menú lateral** oscuro con el logo. **Solo aparecen las secciones permitidas** para tu rol.
- Abajo del menú, el aviso **"Conexión protegida"**, que indica cómo te autenticaste (SSO, LDAP o Demo).
- **Barra superior:** título, avatar con tus iniciales, nombre, rol y botón **Salir** (es un formulario POST con CSRF).
- **Mensajes** de éxito o error en la parte superior, que se pueden cerrar.
- **Aviso de sesión:** un minuto antes de que caduque por inactividad aparece "Tu sesión está a punto de caducar"; al caducar, se vuelve al login.
- **Adaptable a móvil:** en pantallas pequeñas el menú se abre con el botón ☰.

### 5.3 Panel de control (`/`)

Muestra, adaptado al rol:

- **Nombre de la empresa** (obtenido del banco con `GET /auth/me`) y saludo personalizado.
- **4 indicadores (KPI):**
  1. **Crédito disponible**, en la tarjeta destacada con degradado: suma de lo disponible en la tarjeta principal y el límite total.
  2. **Tarjetas virtuales activas** (cuántas virtuales hay y cuántas están bloqueadas).
  3. **Gasto de los últimos 14 días** y número de operaciones denegadas.
  4. **Alertas abiertas**.
- **Gráfico "Evolución del gasto":** barras diarias de los últimos 14 días; al pasar el ratón se ve el importe de cada día. Es SVG generado en el servidor, sin librerías.
- **Últimos movimientos:** los 6 más recientes, con comercio, categoría, fecha, estado e importe.
- **Tarjeta principal:** dibujo de la tarjeta (PAN enmascarado, disponible, caducidad) y barra de **% consumido**.
- **Nivel de riesgo:** cuántas operaciones son de riesgo bajo, medio o alto según el banco.
- **Alertas pendientes:** las 5 más recientes, con su severidad.
- **Botones rápidos:** "Movimientos" y "Nueva tarjeta virtual" (este último solo si tienes permiso).
- **Si el banco falla en un bloque, el resto del panel sigue funcionando** y se muestra un aviso.
- **El auditor** no ve datos financieros en el panel: se le redirige a Auditoría.

### 5.4 Tarjetas (`/tarjetas`)

- **Tarjeta principal:** dibujo grande + ficha (límite, disponible, consumido, último uso) + barra de uso.
- **Tarjetas virtuales:** cuadrícula de tarjetas, cada una con su tipo (**permanente** o **un solo uso**), restricción (categoría o comercio) y estado. Las inactivas se ven en gris.
- **Botón "Nueva tarjeta virtual"** solo si tu rol puede crear y el banco lo permite.

### 5.5 Crear tarjeta virtual (`/tarjetas/nueva`)

- **Tipo:** "De un solo uso" (se invalida tras la primera compra) o "Permanente (varios usos)".
- **Límite (EUR):**
  - debe estar entre 0,01 y 5.000 (máximo de la API),
  - además, **no puede superar tu nivel de autorización**: Operador 1.000 €, Administración 5.000 €. Se muestra a la derecha: "Tu nivel de autorización: 1.000,00 €".
- **Caducidad:** entre 1 y 1095 días.
- **Restricción opcional:** por **categoría de comercio (MCC)** (supermercados, software, hoteles…) o por **nombre de comercio**.
- Al emitirla: llamada `POST /cards/virtual`, evento `CARD_CREATE` en la auditoría y redirección al detalle.

### 5.6 Detalle de tarjeta (`/tarjetas/<id>`)

- Dibujo de la tarjeta y ficha completa: tipo, límite, disponible, categoría y comercio permitidos, último uso, caducidad e identificador.
- **Movimientos de esta tarjeta** (si tienes permiso para ver movimientos).
- **Acciones**, según permisos y estado de la tarjeta:
  - **Simular compra** (solo virtuales activas).
  - **Revocar tarjeta** (solo virtuales; pide confirmación porque es **irreversible**). La tarjeta principal **no** se puede revocar desde la app.
  - **Solicitar desbloqueo** (solo si la tarjeta está **bloqueada**): se escribe un motivo de 3 a 280 caracteres y el banco crea una alerta de revisión.
- Si el identificador no es un UUID válido o no existe: **404**.

### 5.7 Simular compra (`/tarjetas/<id>/compra`)

- **Campos:** importe, comercio, país y categoría (MCC).
- El banco **evalúa la operación con su motor antifraude** y devuelve el resultado (aprobada, denegada…) con una **puntuación de riesgo**.
- Se registra `CARD_PURCHASE` y se te lleva al detalle del movimiento generado.
- Si la tarjeta es de un solo uso, se avisa de que quedará inutilizada.

### 5.8 Movimientos (`/movimientos`)

- **Filtros:** estado, nivel de riesgo y rango de fechas (hora de Madrid). Los filtros van en la URL, así que se puede compartir el enlace.
- **Tabla:** comercio y categoría, fecha, país, riesgo con su puntuación, estado e importe.
- **Paginación** de 25 en 25.
- **Botón "Exportar firmado"** (solo Analista de riesgos y Administración): descarga un **ZIP** con:
  - `movimientos_<fecha>.csv`: hasta 2.000 filas, con protección contra *CSV injection*,
  - `movimientos_<fecha>.csv.sig`: la **firma digital RSA-PSS**,
  - `clave_publica.pem`: para comprobar la firma,
  - `COMO_VERIFICAR.txt`: el comando `openssl` exacto.
- La exportación se registra (`TRANSACTIONS_EXPORT`) con el número de filas y los filtros usados.

### 5.9 Detalle de movimiento (`/movimientos/<id>`)

- Importe grande, estado, comercio, país, MCC, fecha de liquidación, origen y enlace a la tarjeta.
- **Análisis de riesgo del banco:** indicador circular con la puntuación sobre 100, nivel de riesgo e **indicadores detectados** (por ejemplo `velocity` o `new_merchant`).

### 5.10 Alertas (`/alertas` y `/alertas/<id>`)

- **Listado** con filtros por estado (abiertas, confirmadas, resueltas) y severidad. Cada alerta muestra el título, la descripción, la severidad, el estado y la fecha.
- **Detalle:** descripción completa, **acción recomendada por el banco**, enlace a la operación relacionada y botón **"Confirmar alerta"**. Este botón solo está disponible para Analista de riesgos y Administración, pide confirmación y registra `ALERT_ACKNOWLEDGE`.

### 5.11 Auditoría (`/auditoria`)

- **Indicador de integridad**, en la parte superior:
  - verde: "Cadena íntegra: N eventos verificados con HMAC-SHA256",
  - rojo: "¡Integridad comprometida! La cadena se rompe en el evento #X".
- **Filtros:** usuario, acción y resultado.
- **Tabla:** número, fecha, usuario e IP, acción, objetivo, resultado y un desplegable **"Ver"** con todos los detalles (navegador, ruta, X-Request-ID, datos de la operación…).
- **Botón "Verificar integridad":** recalcula toda la cadena y registra la propia verificación.
- **Botón "Exportar firmado":** ZIP con el CSV de la auditoría firmado con RSA.
- Solo pueden verla **Auditoría** y **Administración**. **No existe ninguna forma de editar o borrar eventos** desde la app.

### 5.12 Páginas de error

Página genérica con el código (403, 404, 500…), un mensaje amable y el **código de incidencia** (X-Request-ID) para buscarlo en los logs. **Nunca** se muestran trazas ni detalles internos.

---

## 6. Integración con la API de MKD Fintech (Web Services)

### 6.1 Datos de la API

- **Documentación:** `https://banco.passerlabs.com/api/v1/scalar` (contrato OpenAPI 3.1 en `/api/v1/openapi.json`).
- **Tipo:** **REST + JSON** sobre **HTTPS**.
- **Autenticación:** el grupo tiene un `client_id` y un `client_secret`. Se cambian por un **token Bearer** con caducidad y *scopes*.
- **Comprobado al analizarla:** por HTTP el servidor responde **301** (redirección a HTTPS). Si la app usara `http://`, las credenciales viajarían en claro en esa primera petición. Por eso **la app rechaza cualquier URL http**.

### 6.2 Las 13 operaciones y dónde se usan

| Método y ruta | Para qué | *Scope* | Método del cliente | Pantalla |
|---|---|---|---|---|
| `POST /auth/token` | Obtener el token | — | `_issue_token` | (interno) |
| `GET /auth/me` | Identidad del grupo/empresa | — | `get_identity` | Panel |
| `GET /cards` | Listar tarjetas | `cards:read` | `list_cards` | Panel, Tarjetas |
| `GET /cards/{id}` | Detalle de tarjeta | `cards:read` | `get_card` | Detalle tarjeta |
| `POST /cards/virtual` | Crear tarjeta virtual (`SINGLE_USE` / `PERMANENT`) | `cards:write` | `create_virtual_card` | Nueva tarjeta |
| `POST /cards/{id}/authorize` | Simular compra | `cards:write` | `authorize_purchase` | Simular compra |
| `POST /cards/{id}/revoke` | Revocar tarjeta virtual | `cards:write` | `revoke_card` | Detalle tarjeta |
| `POST /cards/{id}/unblock-requests` | Pedir desbloqueo | `cards:write` | `request_unblock` | Detalle tarjeta |
| `GET /transactions` | Listar y filtrar movimientos | `transactions:read` | `list_transactions` | Panel, Movimientos |
| `GET /transactions/{id}` | Detalle de movimiento | `transactions:read` | `get_transaction` | Detalle movimiento |
| `GET /alerts` | Listar y filtrar alertas | `alerts:read` | `list_alerts` | Panel, Alertas |
| `GET /alerts/{id}` | Detalle de alerta | `alerts:read` | `get_alert` | Detalle alerta |
| `POST /alerts/{id}/acknowledge` | Confirmar alerta | `alerts:write` | `acknowledge_alert` | Detalle alerta |

### 6.3 Cómo se protege la integración (`mkd/client.py`)

1. **Solo HTTPS:** si la URL no empieza por `https://`, la clase no se crea.
2. **Token en memoria del servidor:** nunca va al navegador ni a los logs (`repr=False`). Se **renueva 30 s antes** de caducar y está protegido con un *lock* para que dos hilos no pidan token a la vez.
3. **Si el banco responde 401** (token revocado), se pide un token nuevo y se reintenta **una sola vez**.
4. **`allow_redirects=False`:** una redirección maliciosa no puede llevarse la cabecera `Authorization` a otro servidor.
5. **Timeout** en todas las llamadas (10 s por defecto).
6. **Validación de respuestas:** si el banco devolviera datos con otra forma, se rechazan (error controlado).
7. **Identificadores tipados como UUID:** es imposible inyectar rutas como `../admin`.
8. **Errores traducidos:**

| Código | Excepción |
|---|---|
| 401 | `MKDAuthenticationError` |
| 403 | `MKDPermissionError` |
| 404 | `MKDNotFoundError` |
| 422 | `MKDValidationError` (con detalle por campo) |
| 400 / 409 | `MKDConflictError` |
| 429 | `MKDRateLimitError` |
| 5xx y *timeouts* | `MKDUnavailableError` |

9. **Registro de cada llamada** con método, ruta, código, duración y el **`x-request-id` del banco** (para correlacionar con el banco si hay incidencias).
10. **Importes como texto** (`"99.50"`) y `Decimal` internamente: no se pierden céntimos por redondeo.
11. **Paginación con tope** (`iter_all_pages`, máximo 2.000 elementos): no se puede descargar un volumen ilimitado.

---

## 7. Gestión de identidades: LDAP, SSO e identidad común

### 7.1 La idea

Hay **un único directorio LDAP** con los usuarios y grupos de la empresa (`deploy/ldap/01-estructura.ldif`). Ese directorio lo usan:

- **la app financiera**, directamente (formulario de login),
- **Keycloak** (SSO), mediante *User Federation*,
- **la app de Calidad**, conectándola al mismo Keycloak/LDAP.

Así cada persona tiene **una identidad corporativa común** y una sola contraseña. Con SSO, además, **inicia sesión una vez** y entra en las dos aplicaciones.

### 7.2 Estructura del directorio

```
dc=zumberline,dc=local
├── ou=usuarios     ana.admin, bruno.operador, carla.riesgos, david.consulta, eva.auditora, intruso
├── ou=grupos       zl-administradores, zl-operadores, zl-riesgos, zl-consulta, zl-auditores,
│                   calidad-usuarios (el "intruso" solo está aquí → entra en Calidad, no en Finanzas)
└── ou=servicios    svc-finanzas (cuenta de servicio de SOLO LECTURA para la app)
```

### 7.3 Login LDAP paso a paso (`ldap_provider.py`)

1. **Se valida el formato del usuario** (solo `A-Z a-z 0-9 . _ -`, como máximo 64 caracteres). Se **rechaza la contraseña vacía**: en LDAP, un *bind* con contraseña vacía es un **bind anónimo** que el servidor da por bueno (vulnerabilidad clásica).
2. La app se conecta con la **cuenta de servicio** (`svc-finanzas`) por **LDAPS o StartTLS**, **validando el certificado** del servidor.
3. **Busca** al usuario: `(&(objectClass=inetOrgPerson)(uid=<usuario escapado>))`. El usuario se **escapa** con `escape_filter_chars`, así que un ataque como `*)(uid=*))(|(uid=*` no funciona. Si salen 0 o más de 1 resultados, se rechaza.
4. Hace **bind con el DN del usuario y su contraseña**. Si el LDAP lo acepta, la contraseña es correcta. **La app nunca guarda contraseñas.**
5. Busca los **grupos** del usuario (`member=<DN>`) y los traduce a roles con `GROUP_ROLE_MAP`.
6. **Sin roles → no entra**, aunque la contraseña sea correcta.
7. Solo pide los atributos necesarios, limita los resultados (`size_limit`) y usa *timeouts*. La conexión es de **solo lectura**.
8. También funciona con **Active Directory**: `LDAP_USER_ATTR=sAMAccountName` y `LDAP_USER_OBJECT_CLASS=user`.

### 7.4 SSO con Keycloak paso a paso (`oidc_provider.py`)

1. **"Entrar con SSO"** → `/sso/login` → redirige a Keycloak con **PKCE (S256)**, `state` y `nonce`.
2. Keycloak autentica al usuario contra el LDAP (y puede exigir **OTP/MFA**, que se configura en Keycloak).
3. Keycloak devuelve un `code` a `/sso/callback`. Authlib lo cambia por tokens y **comprueba automáticamente**: `state`, PKCE, **firma del ID Token (JWT)** con las claves públicas de Keycloak, `nonce`, emisor, audiencia y caducidad.
4. Los roles se leen de `groups`, `realm_access.roles` o `resource_access.<cliente>.roles` (como el JWT de Keycloak que aparece en la teoría, p. 91).
5. **Logout:** cierra la sesión local **y** la de Keycloak (`end_session_endpoint`), para no dejar sesiones SSO abiertas.

### 7.5 Sesión (`session.py` + `store.py`)

- La cookie solo lleva un **identificador aleatorio** (`sid`, 256 bits) y los datos mínimos del usuario. Está **firmada** con `SECRET_KEY`.
- El `sid` se comprueba **en el servidor** en cada petición. Al hacer logout o al caducar se **revoca**, así que **una cookie robada deja de servir** (teoría: *session hijacking*).
- La sesión **caduca por inactividad** a los 15 minutos y **de forma absoluta** a las 8 horas.
- Al iniciar sesión se borra la sesión anterior (**anti fijación de sesión**).
- La cookie es `HttpOnly` (JavaScript no la lee), `Secure` (solo HTTPS, en producción), `SameSite=Lax` (no se envía desde otros sitios) y en producción se llama `__Host-zl_session` (atada al dominio exacto).

---

## 8. Autorización: roles, permisos y nivel de autorización

### 8.1 Roles (grupo LDAP → rol)

| Grupo LDAP / Keycloak | Rol | Para quién |
|---|---|---|
| `zl-administradores` | **ADMIN** | Dirección financiera |
| `zl-operadores` | **OPERATOR** | Quien gestiona las tarjetas |
| `zl-riesgos` | **RISK_ANALYST** | Prevención del fraude |
| `zl-consulta` | **VIEWER** | Solo consulta |
| `zl-auditores` | **AUDITOR** | Control interno / auditoría |

### 8.2 Matriz de permisos

| Permiso | ADMIN | OPERATOR | RISK_ANALYST | VIEWER | AUDITOR |
|---|:-:|:-:|:-:|:-:|:-:|
| Ver panel | ✅ | ✅ | ✅ | ✅ | — |
| Ver tarjetas | ✅ | ✅ | ✅ | ✅ | — |
| Crear tarjeta virtual | ✅ (≤5.000 €) | ✅ (≤1.000 €) | — | — | — |
| Revocar tarjeta | ✅ | ✅ | ✅ | — | — |
| Simular compra | ✅ | ✅ | — | — | — |
| Solicitar desbloqueo | ✅ | ✅ | — | — | — |
| Ver movimientos | ✅ | ✅ | ✅ | ✅ | ✅ |
| Exportar movimientos firmados | ✅ | — | ✅ | — | — |
| Ver alertas | ✅ | ✅ | ✅ | ✅ | — |
| Confirmar alertas | ✅ | — | ✅ | — | — |
| Ver auditoría | ✅ | — | — | — | ✅ |
| Exportar auditoría | ✅ | — | — | — | ✅ |

### 8.3 Principios aplicados

1. **Denegar por defecto:** si un grupo no está en el mapa, no da ningún rol. Sin rol, no se entra.
2. **Mínimo privilegio:** cada rol tiene lo justo. El auditor no ve tarjetas ni alertas; el de consulta no modifica nada.
3. **Segregación de funciones:** quien crea tarjetas (operador) no confirma alertas de fraude (analista), y quien audita no opera.
4. **Nivel de autorización:** el mismo permiso "crear tarjeta" tiene **límites distintos** según el rol.
5. **Doble barrera:**
   - el decorador `@require_permission` en la vista,
   - y otra vez en el servicio, que además comprueba el **scope que el banco concede** al grupo. Si el banco no da `cards:write`, la operación no se ofrece aunque el rol la permita.
6. **La interfaz se adapta** (menú y botones), pero **la seguridad está en el servidor**: forzar un POST a mano devuelve **403** y queda auditado.

---

## 9. Medidas de seguridad, una por una

### 9.1 Correspondencia con OWASP Top 10 **2025** (la versión de la teoría, p. 22)

| OWASP 2025 | Riesgo | Cómo lo mitiga la app |
|---|---|---|
| **A01** Broken Access Control | Acceder a lo que no te toca | RBAC con doble barrera, IDs UUID, 403 + auditoría, CSRF, sin *open redirect* |
| **A02** Security Misconfiguration | Configuración insegura | `config.py` impide arrancar con configuración insegura; cabeceras; sin modo debug; sin versión del servidor |
| **A03** Software Supply Chain Failures | Dependencias vulnerables | Versiones fijadas, **pip-audit** en CI, sin librerías JS externas |
| **A04** Cryptographic Failures | Datos sin cifrar o claves débiles | HTTPS/TLS, AES-256-GCM, RSA-PSS 3072, HMAC-SHA256, *hash* scrypt, secretos fuera del código |
| **A05** Injection | SQL, LDAP, XSS, CSV | Consultas parametrizadas, escape LDAP + lista blanca, autoescape de Jinja + CSP, CSV neutralizado |
| **A06** Insecure Design | Lógica de negocio débil | Niveles de autorización, Post/Redirect/Get, revocación solo de virtuales, topes de exportación |
| **A07** Authentication Failures | Fuerza bruta, sesiones | Bloqueo de cuentas, *rate limit*, mensajes genéricos, sesiones revocables con caducidad, SSO + MFA |
| **A08** Software & Data Integrity Failures | Datos manipulados | Cadena HMAC de auditoría, informes firmados con RSA, validación de respuestas del banco |
| **A09** Logging & Alerting Failures | No detectar ataques | Auditoría de logins, fallos, bloqueos, accesos denegados y operaciones; X-Request-ID |
| **A10** Mishandling of Exceptional Conditions | Errores que filtran información o rompen la app | Errores genéricos con código de incidencia, degradación controlada en el panel, *timeouts* |

### 9.2 Lista completa de controles

**Transporte y servidor**
- HTTPS obligatorio hacia el banco, LDAPS/StartTLS hacia el LDAP y HTTPS hacia Keycloak (en producción, si no, la app no arranca).
- nginx: solo TLS 1.2/1.3 con cifrados fuertes, redirección de 80 a 443, HSTS, `server_tokens off`, solo GET/POST/HEAD (TRACE y otros → 405), cuerpo máximo de 64 KB y *rate limit* (general y del login).

**Cabeceras HTTP** (`security/headers.py`)

| Cabecera | Para qué |
|---|---|
| `Content-Security-Policy` | Solo se cargan recursos propios, sin scripts en línea; nadie puede meter la app en un iframe → mitiga **XSS** y *clickjacking* |
| `X-Frame-Options: DENY` | Anti *clickjacking* (teoría p. 33) |
| `X-Content-Type-Options: nosniff` | El navegador no "adivina" tipos de fichero |
| `Referrer-Policy: same-origin` | No se filtran URLs internas |
| `Permissions-Policy` | Cámara, micrófono, geolocalización… desactivados |
| `Cross-Origin-Opener-Policy` / `Cross-Origin-Resource-Policy` | Aislamiento frente a otras pestañas y sitios |
| `Strict-Transport-Security` | Siempre HTTPS (producción) |
| `Cache-Control: no-store` | Los datos bancarios no quedan en la caché |
| Sin `Server` ni `X-Powered-By` | No se revelan tecnología ni versión |
| `X-Request-ID` | Trazabilidad de cada petición |

**Entradas**
- Validación en el servidor de cada campo (WTForms) y otra vez en los modelos (pydantic).
- `MAX_CONTENT_LENGTH = 64 KB`.
- Usuario: lista blanca de caracteres. Contraseña: máximo 256 caracteres (evita DoS con contraseñas enormes).
- Rutas con `<uuid:...>`: cualquier otra cosa da 404.

**Salidas**
- Jinja escapa todo automáticamente: un comercio llamado `<script>` se muestra como texto (hay un test que lo comprueba).
- CSV con neutralización de fórmulas (`=`, `+`, `-`, `@`).

**Autenticación**
- Mensajes genéricos (sin enumeración de usuarios).
- Bloqueo temporal por cuenta, *rate limit* por IP y *hash* scrypt de las contraseñas demo.
- Tiempo constante: se calcula un *hash* "señuelo" para usuarios inexistentes (anti *timing attack*).

**Sesión:** ver 7.5.

**CSRF:** token en **todos** los formularios POST, incluido el logout.

**Errores:** nunca se muestra la traza ni la respuesta técnica del banco. Se registra en el log del servidor con su `request_id`.

**Secretos:**
- Todo en `.env` (fuera de git) y generado con `secrets` (CSPRNG).
- Mínimo de 32 caracteres para `SECRET_KEY` y `AUDIT_HMAC_KEY`.
- La clave RSA se guarda con permisos `600` y opcionalmente cifrada con contraseña.

**Producción "a prueba de despistes":** `APP_ENV` por defecto es **production**, el modo más estricto.

---

## 10. Criptografía aplicada

| Técnica | Dónde | Para qué | Teoría |
|---|---|---|---|
| **TLS** (HTTPS / LDAPS) | Todas las comunicaciones | Confidencialidad en tránsito | WS Seguridad p. 115 y 127; LDAP p. 81 |
| **AES-256-GCM** (simétrico) | `crypto/cipher.py` | Cifrar en reposo los datos personales de la auditoría (IP, navegador, detalles) | Simétrica p. 140-146 |
| **HMAC-SHA256** | `audit/audit_log.py` | Integridad y autenticidad de la cadena de auditoría | WS Seguridad p. 128 |
| **RSA-PSS 3072 + SHA-256** (asimétrico) | `crypto/signing.py` | Firma digital de los informes exportados | Asimétrica p. 148-151 |
| **scrypt** | `dev_provider.py` | *Hash* de contraseñas (usuarios demo) | WS Seguridad p. 119 |
| **CSPRNG** (`secrets`) | `crypto/keys.py`, `store.py` | Claves, secretos e identificadores de sesión impredecibles | — |

**Puntos para la defensa:**

- **¿Por qué GCM y no ECB, como el ejemplo de clase (p. 146)?**
  - ECB cifra igual dos bloques iguales, así que **revela patrones**.
  - GCM usa un **nonce aleatorio** en cada cifrado: el mismo texto da un resultado distinto cada vez (hay un test que lo demuestra).
  - Además **autentica**: si alguien modifica un solo byte, el descifrado falla. Esto cubre la carencia que señala la teoría ("el cifrado simétrico no proporciona autenticación").
- **¿Por qué RSA 3072 y no 1024?** 1024 bits ya no es seguro. 3072 equivale a ~128 bits de seguridad (NIST SP 800-57).
- **Cómo comprobar una firma a mano:**
  ```
  openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:-1 \
          -verify clave_publica.pem -signature movimientos_X.csv.sig movimientos_X.csv
  ```
  Resultado esperado: `Verified OK`. Si se cambia un carácter del CSV: `Verification Failure`.
- **HSM (teoría p. 132-138):** las clases criptográficas **reciben la clave desde fuera**. En producción bancaria (PCI DSS) la clave estaría en un **HSM/KMS** (AWS CloudHSM, Azure Key Vault…) y solo habría que cambiar de dónde se carga, no el código de cifrado.

---

## 11. Auditoría y trazabilidad

### 11.1 Qué se registra

| Evento | Cuándo |
|---|---|
| `LOGIN_SUCCESS` / `LOGIN_FAILURE` / `LOGIN_LOCKED` / `LOGIN_NO_ACCESS` | Cada intento de login, con su resultado |
| `LOGOUT` / `SESSION_EXPIRED` | Fin de sesión |
| `ACCESS_DENIED` | Alguien intenta entrar donde no puede (indica qué permiso le faltaba) |
| `CARD_CREATE` / `CARD_REVOKE` / `CARD_PURCHASE` / `CARD_UNBLOCK_REQUEST` | Operaciones con tarjetas, **con éxito o fallo** (y el código y request-id del banco si falló) |
| `ALERT_ACKNOWLEDGE` | Confirmación de alertas |
| `TRANSACTIONS_EXPORT` / `AUDIT_EXPORT` | Exportaciones (filas, filtros y nombre del fichero) |
| `AUDIT_VERIFY` | Verificación de integridad |
| `BANK_API_ERROR` | Credenciales del banco rechazadas o mal configuradas |

Cada evento guarda: **quién** (usuario), **cuándo** (UTC), **qué** (acción), **sobre qué** (objetivo), **resultado** y, cifrados, IP, navegador, método, ruta, X-Request-ID y datos de la operación.

### 11.2 Cómo se garantiza que nadie lo manipula

```
evento 1: mac1 = HMAC(clave, "000…0" | datos1)
evento 2: mac2 = HMAC(clave, mac1    | datos2)
evento 3: mac3 = HMAC(clave, mac2    | datos3)   … y así sucesivamente
```

- **Si alguien modifica el evento 2** directamente en la base de datos, su MAC deja de cuadrar → "cadena rota en el evento #2".
- **Si alguien borra el evento 2**, el evento 3 apunta a un MAC que ya no existe → "cadena rota en el evento #3".
- **Sin la clave HMAC** (que no está en la base de datos) no se puede recalcular la cadena.
- Los tests `test_modificar_un_evento_rompe_la_cadena` y `test_borrar_un_evento_rompe_la_cadena` lo demuestran.

---

## 12. Pruebas y análisis de seguridad

### 12.1 Resultado actual

- **114 pruebas, 114 superadas.**
- **Cobertura: 89 %** (mínimo exigido: 80 %).
- **bandit** (análisis estático de seguridad): **0 incidencias**. Había dos avisos B608 de "posible inyección SQL" que se revisaron: eran **falsos positivos** (los nombres de columna son fijos y los valores van como parámetros) y están justificados en el código.
- **pip-audit:** **ninguna vulnerabilidad conocida** en las dependencias.

### 12.2 Qué prueba cada archivo

| Archivo | Qué comprueba |
|---|---|
| `test_auth.py` | Login correcto e incorrecto con el mismo mensaje, bloqueo de cuenta, usuario sin grupo, inyección en el usuario, *open redirect*, logout que invalida la cookie robada, logout solo por POST, caducidad de sesión, CSRF obligatorio, flags de la cookie, cabeceras de seguridad y auditoría del login |
| `test_authorization.py` | **Matriz rol × pantalla** (12 casos), auditor redirigido, POST forzado sin permiso → 403, acceso denegado auditado, menú filtrado, botones según estado y operación bloqueada si el banco no da el *scope* |
| `test_views.py` | Panel, listado, crear tarjeta, **límite del operador**, límite del administrador, validación de entrada, revocar, no revocar la principal, compra, desbloqueo, 404 con ID inválido, filtros, **exportación con firma verificable** (y que falla si se altera), confirmar alerta, auditoría, error del banco **sin filtrar detalles**, **XSS escapado** y `/salud` |
| `test_mkd_client.py` | Rechazo de HTTP, secreto oculto, reutilización y caducidad del token, cabecera Bearer, reintento ante 401, mapeo de 403/404/422/500, **no seguir redirecciones**, *timeout*, respuesta malformada, importe como texto, filtros, ID inválido y paginación con tope |
| `test_security_units.py` | AES-GCM (ida y vuelta, nonce distinto, manipulación detectada, clave incorrecta), RSA (firma, verificación, recarga con contraseña), auditoría (cifrado en disco, cadena íntegra, modificación y borrado detectados, inyección SQL en filtros), **configuración insegura que no arranca** (7 casos), RBAC, bloqueo temporal, sesión absoluta, *CSV injection* y validación de modelos |
| `test_identity_providers.py` | LDAP contra un **directorio simulado**: login con roles, contraseña mala, usuario inexistente, **contraseña vacía (bind anónimo) rechazada**, **inyección LDAP bloqueada**, usuario sin grupo, atributo no permitido. OIDC: roles desde grupos, realm y cliente; sin roles; usuario inválido |

### 12.3 Cómo ejecutarlas

```
.venv\Scripts\python -m pytest --cov=zumberline --cov-report=term-missing
.venv\Scripts\python -m bandit -r zumberline -q
.venv\Scripts\python -m pip_audit -r requirements.txt
```

### 12.4 Relación con la OWASP Testing Guide (teoría p. 49)

Se han cubierto las categorías de **gestión de identidad**, **autenticación**, **autorización**, **gestión de sesión**, **validación de entrada**, **manejo de errores**, **criptografía**, **lógica de negocio** y **pruebas del lado del cliente** (CSP/XSS). Las pruebas dinámicas contra la app desplegada (ZAP, Burp, al estilo Juice Shop) quedan para la fase de **hardening**.

---

## 13. Despliegue seguro (Docker, nginx, LDAP, Keycloak, CI)

### 13.1 Imagen Docker (`Dockerfile`)

- Base `python:3.12-slim-bookworm` (mínima), dependencias fijadas y sin caché.
- Se ejecuta con el usuario **`zumberline`, no root**.
- Solo se copia el código necesario: `.dockerignore` deja fuera `.env`, `tests/`, las claves y las bases de datos.
- *Healthcheck* contra `/salud` y servidor **waitress** sin cabecera `Server`.

### 13.2 Entorno completo (`docker-compose.yml`)

| Servicio | Función | Bastionado |
|---|---|---|
| **nginx** | Única puerta de entrada (80 → 443), TLS, *rate limit* | Sistema de ficheros de solo lectura |
| **app** | Zumberline Finanzas | Solo lectura, `cap_drop: ALL`, `no-new-privileges`, usuario no root, volumen solo para `instance/` |
| **openldap** | Directorio corporativo | Red interna, `LDAP_TLS_ENFORCE` (rechaza binds sin cifrar), carga el LDIF |
| **keycloak** | SSO | Red interna; se publica solo a través de nginx con TLS |

**Redes:**
- `backend` es **interna**: LDAP y Keycloak no tienen salida a Internet ni se publican.
- Solo la app tiene la red `egress`, para llegar a MKD Fintech.

**Certificados:** `deploy/certs/generar_certificados.sh` crea una **CA propia** del laboratorio y un certificado para `finanzas`, `sso` y `openldap` (teoría: certificados emitidos por una CA, p. 67).

### 13.3 Integración continua (`.github/workflows/ci.yml`)

En cada cambio se ejecutan **pruebas con cobertura mínima del 80 %**, **bandit**, **pip-audit** y la **construcción de la imagen Docker**. Si algo falla, no se despliega. El pipeline tiene permisos mínimos (`contents: read`).

---

## 14. Cómo arrancar la aplicación

### 14.1 Demo visual con datos simulados (sin credenciales del banco)

```
cd "APP BANCARIA"
.venv\Scripts\python -m scripts.demo_server
```
Abrir http://127.0.0.1:8001 y entrar con `ana.admin` (o cualquier usuario demo). La contraseña está en `DEV_USERS_PASSWORD` del fichero `.env`.

### 14.2 Contra el banco real (MKD Fintech)

1. Poner en `.env` el `MKD_CLIENT_ID` y el `MKD_CLIENT_SECRET` del grupo.
2. Ejecutar `.venv\Scripts\python run.py` → http://127.0.0.1:8000

### 14.3 Generar secretos nuevos

```
.venv\Scripts\python -m zumberline.crypto.keys
```

### 14.4 Entorno completo con Docker

1. `bash deploy/certs/generar_certificados.sh`
2. Completar `.env`: `APP_ENV=production`, los secretos, las credenciales MKD, `LDAP_BIND_PASSWORD`, `OIDC_CLIENT_SECRET`, `LDAP_ADMIN_PASSWORD`, `KC_ADMIN_USER` y `KC_ADMIN_PASSWORD`.
3. Añadir al fichero `hosts`: `127.0.0.1 finanzas.zumberline.local sso.zumberline.local`
4. Ejecutar `docker compose up -d --build`.
5. Asignar contraseñas en LDAP (el LDIF no trae ninguna) con `ldappasswd`, incluida la de `svc-finanzas`.
6. En Keycloak:
   - crear el realm `zumberline`,
   - añadir *User Federation* → LDAP,
   - crear el cliente `zumberline-finanzas` (confidencial, PKCE S256, redirect `https://finanzas.zumberline.local/sso/callback`),
   - añadir el mapper `groups`,
   - y (recomendado) la política **OTP** obligatoria para tener MFA.

---

## 15. Correspondencia con la rúbrica (RA → evidencia)

| RA | Qué evalúa | Evidencia en el proyecto |
|---|---|---|
| **PPS RA1** | Fundamentos de POO | Clases con estado y métodos (`MKDFintechClient`, `AuditLog`, `AuthenticatedUser`), propiedades (`usage_percent`, `is_active`), enumeraciones (`Role`, `Permission`, `UsageType`) |
| **PPS RA2** | Programas organizados en clases | Arquitectura en capas (web → services → mkd), una clase por responsabilidad, **inyección de dependencias** (`Container`), *dataclasses* inmutables |
| **PPS RA3** | Características avanzadas de POO | **Clase abstracta + polimorfismo** (`PasswordAuthProvider` → LDAP / Dev), **herencia** de servicios y excepciones, decoradores (`require_permission`), genéricos (`TypeVar`), *context managers*, métodos de clase (`from_session`, `load_or_create`) |
| **PPS RA4** | Probar aplicaciones analizando el código | 114 pruebas (unitarias, integración y seguridad), 89 % de cobertura, dobles de prueba (`FakeMKDClient`, LDAP simulado, `responses`) |
| **PPS RA5** | Nivel de seguridad, vectores y riesgos | Análisis OWASP 2025 (apartado 9), matriz de roles, riesgos de la API (redirección HTTP 301 detectada) |
| **PPS RA6** | Detectar y corregir vulnerabilidades web, configurar servidores | CSP y cabeceras, CSRF, XSS, inyecciones SQL/LDAP/CSV, nginx bastionado, bandit sin incidencias, falsos positivos justificados |
| **PPS RA7** | Seguridad en apps móviles | Interfaz *responsive* y probada a 390 px; mismas protecciones de servidor; cookies `HttpOnly`/`Secure`; nada sensible en el cliente |
| **PPS RA8** | Despliegue seguro automatizado | Dockerfile no root, compose con redes aisladas y contenedores de solo lectura, CI con tests + SAST + pip-audit + build |
| **Bastionado RA4** | Control de acceso y autenticación preservando la privacidad | LDAP + SSO + RBAC + sesiones + MFA en Keycloak + datos personales cifrados |
| **Bastionado RA5** | Administración de credenciales | Secretos en `.env` generados con CSPRNG, cuenta de servicio de solo lectura, contraseñas fuera del LDIF, *hash* scrypt, bloqueo de cuentas, claves con permisos 600 |

---

## 16. Trazabilidad con la teoría

| Página de la teoría | Concepto | Implementación |
|---|---|---|
| p. 22, 46 | OWASP Top 10 **2025** | Apartado 9.1; comentarios del código con la numeración 2025 |
| p. 29 | Mensajes de login que revelan usuarios; sin contador de intentos | Mensaje genérico + `LoginLockout` |
| p. 29-30 | Roles y permisos personalizados | `security/rbac.py` |
| p. 30 | Permisos de ficheros (nunca 777) | Clave RSA con `0o600`, `umask 077` en el script de certificados, `chmod 700` de `instance/` |
| p. 32 | Ocultar la versión, desactivar TRACE | Sin `Server`/`X-Powered-By`, `server_tokens off`, solo GET/POST/HEAD |
| p. 33 | X-Frame-Options, cookies HttpOnly + Secure | `headers.py`, configuración de cookies en `create_app` |
| p. 58-60 | Factores, fuerza bruta, *phishing*, *session hijacking* | Bloqueo, *rate limit*, SSO + MFA, sesiones revocables |
| p. 59 | Gestores de contraseñas, manejo seguro de tokens | `autocomplete` correcto; token del banco solo en el servidor |
| p. 64-65 | MFA / 2FA | OTP obligatorio configurable en Keycloak |
| p. 66 | OAuth 2.0 / OpenID Connect | `oidc_provider.py` (Authorization Code + PKCE) |
| p. 76 | Segregación de privilegios, auditorías | Roles separados, auditoría |
| p. 81, 85 | LDAPS, bind seguro, filtrado de consultas, anti inyección LDAP | `ldap_provider.py` |
| p. 84 | LDAP como punto de contacto del SSO | Keycloak federado con el mismo LDAP |
| p. 90-93 | SSO, access token JWT de Keycloak, políticas de sesión y tokens | `oidc_provider.py`, `session.py` |
| p. 94 | Punto único de fallo del SSO | Login LDAP directo como alternativa si Keycloak cae |
| p. 108 | REST en contexto bancario (activar/desactivar tarjetas) | Crear/revocar tarjetas en `card_service.py` |
| p. 110 | Autenticación por token, HTTPS, validación de entradas **y respuestas** | `client.py` + `models.py` |
| p. 112 | Errores HTTP adecuados, versionado de la API, *rate limiting* | `exceptions.py`, `/api/v1`, Flask-Limiter + nginx |
| p. 117 | Sanitizar y validar; validación estricta del JSON | WTForms + pydantic |
| p. 119 | Cifrar datos sensibles en reposo; *hash* de contraseñas | AES-256-GCM, scrypt |
| p. 120 | Control de acceso basado en roles | RBAC |
| p. 121 | *Rate limiting* contra DoS | Flask-Limiter + nginx `limit_req` |
| p. 122 | Protección CSRF | Flask-WTF en todos los POST |
| p. 124-125 | Mensajes de error genéricos, códigos HTTP adecuados | `web/errors.py` |
| p. 127 | TLS, certificados de una CA, HSTS | nginx, PKI del laboratorio, cabecera HSTS |
| p. 128 | Firmas digitales, validación de peticiones | RSA-PSS en informes, HMAC en auditoría, UUID tipados |
| p. 129 | Desactivar métodos HTTP inseguros | Solo GET/POST/HEAD |
| p. 130 | Auditoría y registro | `audit/` + logs con X-Request-ID |
| p. 132-138 | HSM | Claves inyectadas desde fuera, listas para HSM/KMS |
| p. 140-146 | Cifrado simétrico AES-256 | `cipher.py` (GCM en lugar de ECB, justificado) |
| p. 148-151 | Cifrado asimétrico RSA, firma con clave privada | `signing.py` |

---

## 17. Estado actual, limitaciones y siguientes pasos

**Probado y funcionando:**
- Toda la app con el **banco simulado**: 114 tests y revisión visual en escritorio y móvil.
- **Sin errores de consola** y **sin violaciones de la CSP**.
- bandit y pip-audit limpios.

**Pendiente (con lo que hace falta):**

1. **Credenciales reales de MKD Fintech:** falta el `MKD_CLIENT_ID` y el `MKD_CLIENT_SECRET` del grupo. Con ellos hay que:
   - probar las 13 operaciones contra el banco real,
   - **confirmar los valores reales de los estados** (`ACTIVE`, `APPROVED`, `HIGH`…). La API no los documenta, así que los filtros y etiquetas usan los valores más probables. Si difieren, solo hay que ajustar `web/presenters.py` y `services/dashboard_service.py`.
2. **El entorno Docker (nginx + OpenLDAP + Keycloak) está escrito pero no se ha podido arrancar** en este equipo (no tiene Docker). Hay que levantarlo en la máquina virtual del laboratorio y ajustar lo que haga falta.
3. **Configurar Keycloak** (realm, federación LDAP, cliente, mapper de grupos y **OTP/MFA**) y conectar también la **app de Calidad** al mismo realm, para demostrar el SSO entre las dos.
4. **Fase de hardening** (la que ya teníais prevista):
   - escaneo dinámico (OWASP ZAP / Burp),
   - revisión de la configuración TLS (testssl.sh),
   - política de contraseñas en LDAP (ppolicy),
   - ACL de LDAP para que `svc-finanzas` sea de solo lectura,
   - copias de seguridad de `instance/` (auditoría),
   - y, si se quiere, *rate limit* compartido con Redis cuando haya varias instancias.
5. **Limitación conocida:** el bloqueo de cuentas y el *rate limit* de la app viven en una sola instancia (SQLite y memoria). Para varias réplicas habría que usar Redis.

---

## 18. Preguntas probables en la defensa

**¿Por qué el navegador no habla directamente con la API del banco?**
Porque necesitaríamos darle el token o el secreto del grupo, y cualquiera podría robarlo desde el navegador. Con el patrón *Backend-for-Frontend* el token **vive solo en nuestro servidor**.

**¿Qué pasa si alguien con usuario válido intenta crear una tarjeta sin permiso?**
- No ve el botón. Si fuerza la petición a mano, `@require_permission` devuelve **403** y se registra `ACCESS_DENIED`.
- Aunque alguien olvidara el decorador en una vista nueva, el servicio vuelve a comprobarlo (defensa en profundidad).

**¿Y si un operador intenta una tarjeta de 3.000 €?**
`AuthorizationLimitError`: "Tu nivel de autorización permite crear tarjetas de hasta 1.000,00 €". No se llama al banco.

**¿Cómo evitáis la inyección LDAP?**
Con dos capas: una lista blanca de caracteres en el usuario y `escape_filter_chars` al construir el filtro. Además, se rechaza la contraseña vacía para evitar el *bind* anónimo.

**¿Cómo sabéis que nadie ha tocado la auditoría?**
Con la cadena HMAC: cualquier modificación o borrado rompe la cadena y la pantalla lo señala con el número de evento. Sin la clave HMAC no se puede recalcular.

**¿Qué diferencia hay entre el HMAC de la auditoría y la firma RSA de los informes?**
- **HMAC es simétrico:** solo quien tiene la clave puede generarlo **y** comprobarlo. Sirve para la integridad interna.
- **RSA es asimétrico:** firmamos con la clave privada y **cualquiera** comprueba con la pública. Sirve para entregar informes a terceros.

**¿Qué pasa si roban la cookie de sesión?**
Caduca a los 15 minutos de inactividad o a las 8 horas como máximo, y si el usuario cierra sesión se revoca en el servidor: la cookie robada deja de valer (hay un test que lo demuestra). Además es `HttpOnly`, así que un XSS no puede leerla, y la CSP impide ese XSS.

**¿Por qué Flask y no un framework "más completo"?**
Porque cada control de seguridad está **a la vista y explicado** en el código: sabemos exactamente qué hace cada línea, que es lo que se evalúa.

**¿Qué haríais en un banco real?**
- Claves en un **HSM/KMS**.
- Redis para sesiones y *rate limit* compartidos.
- **WAF** delante de nginx.
- Monitorización (SIEM) alimentada por la auditoría.
- MFA obligatorio.
- *Pentesting* periódico.
