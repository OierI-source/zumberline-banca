# Despliegue de Zumberline Finanzas en Proxmox (Debian 12)

Guía para configurar, desplegar y actualizar la app bancaria. No contiene ningún secreto: los valores reales viven solo en los servidores.

## 1. Arquitectura

| VM | IP | Servicios | Nombres |
|---|---|---|---|
| VM1 | 10.11.0.73 | WordPress (QualityHub) + **app bancaria** (waitress detrás de Apache) | `banca.zumberline.local`, `calidad.zumberline.local` |
| VM2 | 10.11.0.74 | **Keycloak** (IdP) + **OpenLDAP** (directorio) | `sso.zumberline.local`, `ldap.zumberline.local` |

```
Navegador --HTTPS--> Apache (.73) --> waitress 127.0.0.1:8000 (app) --HTTPS--> API MKD Fintech
    |                                        '--HTTPS (OIDC: token, userinfo)--> Keycloak (.74)
    '--HTTPS (login SSO, PKCE)--> Keycloak (.74) --LDAPS--> OpenLDAP (.74)
WordPress (.73) --HTTPS (OIDC)--> Keycloak (.74)
```

* La app **no habla con LDAP**: delega el login en Keycloak (OIDC + PKCE S256) y recibe los grupos de LDAP en el claim `groups`. Así la app no gestiona contraseñas corporativas.
* Banca y calidad son **dos clientes distintos** del mismo realm de Keycloak.

### Dónde está cada cosa en la .73

| Ruta | Contenido | ¿Cambia al actualizar? |
|---|---|---|
| `/opt/zumberline/app` | Código (clon de git, propiedad de root) | Sí |
| `/opt/zumberline/venv` | Entorno Python 3.12 (Debian 12 trae 3.11; se instala con `uv`) | Solo las dependencias |
| `/etc/zumberline/zumberline.env` | Configuración y secretos (root:zumberline 640) | **No** |
| `/var/lib/zumberline/` | `audit.db`, `security.db`, clave de firma (zumberline 700) | **No** |

La app corre como servicio `zumberline` (usuario sin privilegios ni shell, systemd con bastionado) y solo escucha en `127.0.0.1:8000`.

---

## 2. Subir la app a GitHub (una vez, desde Windows)

1. Crear en GitHub un repositorio **privado** vacío (sin README), `zumberline-banca`.
2. En PowerShell, dentro de la carpeta de la app:

```powershell
cd "C:\Users\oeire\Downloads\App Bancaria\APP BANCARIA"
git init -b main
git add .
git status          # COMPROBAR: no deben aparecer .env, instance/, .venv/, *.pem, *.db
git check-ignore -v .env instance/audit.db .venv   # debe listar los tres
git commit -m "Zumberline Finanzas 1.0 + despliegue Debian"
git remote add origin https://github.com/OierI-source/zumberline-banca.git
git push -u origin main
git tag v1.0 ; git push origin v1.0
```

`.gitignore` ya excluye los secretos y los datos locales. `.gitattributes` fuerza finales de línea LF en los scripts para que funcionen en Linux.

---

## 3. Certificados (CA del laboratorio)

Se usa **una sola CA propia** para todo el laboratorio. En la **.74**, como root:

```bash
bash generar_pki.sh            # el script está en deploy/debian/ del repo
# Resultado en /root/pki-zumberline: ca.crt, ca.key, vm73.crt/key, vm74.crt/key
```

* `ca.key` **no sale nunca** de la .74.
* Copiar a la .73 (`scp`) **solo** `ca.crt`, `vm73.crt` y `vm73.key`.

En **las dos VMs**, instalar los certificados y hacer que el sistema confíe en la CA:

```bash
install -d -m 755 /etc/ssl/zumberline
install -m 644 ca.crt vmXX.crt /etc/ssl/zumberline/      # vm73 en la .73, vm74 en la .74
install -m 640 -g ssl-cert vmXX.key /etc/ssl/zumberline/  # (apt install ssl-cert si no existe el grupo)
cp /etc/ssl/zumberline/ca.crt /usr/local/share/ca-certificates/zumberline-lab-ca.crt
update-ca-certificates
```

La app usa `REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt`, que incluye las CAs públicas (para MKD Fintech) más la del laboratorio (para Keycloak). **Nunca** se desactiva la verificación de certificados.

En los **PCs de prueba** (Windows): importar `ca.crt` en *Entidades de certificación raíz de confianza* (`certmgr.msc`). Firefox tiene su propio almacén: Ajustes → Certificados → Importar.

## 4. Nombres (resolución)

Los certificados se validan por nombre, así que se usan nombres y no IPs. Sin DNS, basta con el fichero hosts:

```
# .73  -> /etc/hosts
10.11.0.73  banca.zumberline.local calidad.zumberline.local
10.11.0.74  sso.zumberline.local ldap.zumberline.local

# .74  -> /etc/hosts
10.11.0.74  sso.zumberline.local ldap.zumberline.local
10.11.0.73  banca.zumberline.local calidad.zumberline.local

# PCs Windows -> C:\Windows\System32\drivers\etc\hosts (las dos líneas)
```

---

## 5. LDAP en la .74 (OpenLDAP con TLS)

**Activar TLS** (StartTLS en 389 y LDAPS en 636):

```bash
install -d -o openldap -g openldap -m 750 /etc/ldap/tls
install -o openldap -g openldap -m 644 /etc/ssl/zumberline/ca.crt /etc/ssl/zumberline/vm74.crt /etc/ldap/tls/
install -o openldap -g openldap -m 600 /etc/ssl/zumberline/vm74.key /etc/ldap/tls/

cat > /tmp/tls.ldif <<'L'
dn: cn=config
changetype: modify
replace: olcTLSCACertificateFile
olcTLSCACertificateFile: /etc/ldap/tls/ca.crt
-
replace: olcTLSCertificateFile
olcTLSCertificateFile: /etc/ldap/tls/vm74.crt
-
replace: olcTLSCertificateKeyFile
olcTLSCertificateKeyFile: /etc/ldap/tls/vm74.key
-
replace: olcTLSProtocolMin
olcTLSProtocolMin: 3.3
L
ldapmodify -Y EXTERNAL -H ldapi:/// -f /tmp/tls.ldif

# Escuchar también en LDAPS
sed -i 's|^SLAPD_SERVICES=.*|SLAPD_SERVICES="ldap:/// ldaps:/// ldapi:///"|' /etc/default/slapd
systemctl restart slapd
```

`olcTLSProtocolMin: 3.3` = TLS 1.2 como mínimo.

**Estructura y cuenta de servicio de Keycloak.** Si el directorio está vacío, cargar `deploy/ldap/01-estructura.ldif` (base `dc=zumberline,dc=local`; si vuestro LDAP usa otra base, adaptadla). Keycloak necesita una cuenta de solo lectura:

```bash
ldapadd -x -H ldapi:/// -D cn=admin,dc=zumberline,dc=local -W -f deploy/ldap/01-estructura.ldif
cat > /tmp/svc-kc.ldif <<'L'
dn: cn=svc-keycloak,ou=servicios,dc=zumberline,dc=local
objectClass: organizationalRole
objectClass: simpleSecurityObject
cn: svc-keycloak
userPassword: {SSHA}SIN-ASIGNAR
L
ldapadd -x -H ldapi:/// -D cn=admin,dc=zumberline,dc=local -W -f /tmp/svc-kc.ldif
ldappasswd -x -H ldapi:/// -D cn=admin,dc=zumberline,dc=local -W -S cn=svc-keycloak,ou=servicios,dc=zumberline,dc=local
```

Los usuarios de prueba también necesitan contraseña (`ldappasswd ... -S uid=ana.admin,ou=usuarios,...`).

**Comprobar TLS** (con validación del certificado):

```bash
echo "TLS_CACERT /etc/ssl/certs/ca-certificates.crt" >> /etc/ldap/ldap.conf
ldapwhoami -x -H ldaps://ldap.zumberline.local -D cn=svc-keycloak,ou=servicios,dc=zumberline,dc=local -W
ldapwhoami -x -ZZ -H ldap://ldap.zumberline.local -D cn=svc-keycloak,ou=servicios,dc=zumberline,dc=local -W
```

**Firewall:** 389/636 solo desde localhost (Keycloak está en la misma VM). Ni la app ni Internet necesitan llegar al LDAP.

---

## 6. Keycloak en la .74

### 6.1 HTTPS y confianza en la CA

En `conf/keycloak.conf`. El usuario que ejecuta Keycloak debe poder leer la clave (`usermod -aG ssl-cert keycloak`):

```properties
hostname=https://sso.zumberline.local:8443
https-certificate-file=/etc/ssl/zumberline/vm74.crt
https-certificate-key-file=/etc/ssl/zumberline/vm74.key
truststore-paths=/etc/ssl/zumberline/ca.crt
http-enabled=false
```

Si Keycloak se publica en el 443 (con un proxy delante), quitad `:8443` aquí **y** en `OIDC_ISSUER` de la app: deben coincidir exactamente.

### 6.2 Realm `zumberline` y federación LDAP

*User federation → Add LDAP provider*:

| Campo | Valor |
|---|---|
| Vendor | Other |
| Connection URL | `ldaps://ldap.zumberline.local:636` |
| Use Truststore SPI | Always / activado |
| Bind type / DN | simple / `cn=svc-keycloak,ou=servicios,dc=zumberline,dc=local` |
| Edit mode | READ_ONLY |
| Users DN | `ou=usuarios,dc=zumberline,dc=local` |
| Username / RDN LDAP attribute | `uid` |
| UUID LDAP attribute | `entryUUID` |
| User object classes | `inetOrgPerson` |

Pulsar *Test connection* y *Test authentication*, luego guardar.

Pestaña *Mappers → Add mapper → group-ldap-mapper*:

| Campo | Valor |
|---|---|
| LDAP Groups DN | `ou=grupos,dc=zumberline,dc=local` |
| Group name LDAP attribute | `cn` |
| Group object classes | `groupOfNames` |
| Membership LDAP attribute / type | `member` / DN |
| Mode | READ_ONLY |

Después: *Action → Sync all users* y, en el mapper, *Sync LDAP groups to Keycloak*. En *Groups* deben aparecer los `zl-*`.

### 6.3 Cliente `zumberline-banca` (app bancaria)

*Clients → Create client*:

| Campo | Valor |
|---|---|
| Client ID | `zumberline-banca` |
| Client authentication | ON (confidencial) |
| Standard flow | ON — Direct access grants: **OFF** |
| Valid redirect URIs | `https://banca.zumberline.local/sso/callback` |
| Valid post logout redirect URIs | `https://banca.zumberline.local/login` |
| Web origins | `https://banca.zumberline.local` |
| Advanced → PKCE Method | **S256** |

* En *Client scopes → zumberline-banca-dedicated → Add mapper → By configuration → Group Membership*: nombre y claim `groups`, **Full group path OFF**, añadir al ID token, al access token y a userinfo.
* *Credentials* → copiar el *Client secret* a `OIDC_CLIENT_SECRET` en la .73.

Para WordPress se crea **otro cliente** (por ejemplo `qualityhub`) con su propia redirect URI.

---

## 7. Primera instalación de la app en la .73

### 7.1 Acceso de solo lectura al repositorio (deploy key)

```bash
ssh-keygen -t ed25519 -f /root/.ssh/zumberline_deploy -N "" -C "deploy@asir2"
cat /root/.ssh/zumberline_deploy.pub
# GitHub -> repo -> Settings -> Deploy keys -> Add deploy key (SIN "Allow write access")
cat >> /root/.ssh/config <<'C'
Host github-zumberline
    HostName ssh.github.com
    Port 443
    User git
    IdentityFile /root/.ssh/zumberline_deploy
C
```

Se usa `ssh.github.com:443` por si la red del centro bloquea el puerto 22.

### 7.2 Clonar e instalar

```bash
apt install -y git
git clone git@github-zumberline:OierI-source/zumberline-banca.git /opt/zumberline/app
bash /opt/zumberline/app/deploy/debian/instalar.sh
```

`instalar.sh` es idempotente: se puede repetir sin miedo. Hace lo siguiente:

* Instala Apache, uv, Python 3.12 y las dependencias.
* Crea el usuario `zumberline` y los directorios con sus permisos.
* Crea `/etc/zumberline/zumberline.env` y **genera** `SECRET_KEY`, `AUDIT_HMAC_KEY`, `DATA_ENCRYPTION_KEY` y la clave RSA de firma.
* Instala el servicio systemd, el sitio de Apache y el comando `zumberline-deploy`.

### 7.3 Completar la configuración

```bash
nano /etc/zumberline/zumberline.env    # MKD_CLIENT_ID, MKD_CLIENT_SECRET, OIDC_CLIENT_SECRET (y :8443 en OIDC_ISSUER si aplica)
a2ensite zumberline-banca && systemctl reload apache2   # si instalar.sh no lo activó por faltar el certificado
systemctl restart zumberline
systemctl status zumberline
journalctl -u zumberline -f        # logs en directo
```

Si falta o sobra algo en la configuración, la app **se niega a arrancar** y explica el motivo en `journalctl`.

---

## 8. Actualizar la app (día a día)

```
PC: cambio -> pruebas (pytest) -> git commit -> git push       (GitHub Actions pasa tests, bandit y pip-audit)
.73: zumberline-deploy
```

| Comando (en la .73, como root) | Efecto |
|---|---|
| `zumberline-deploy` | Despliega lo último de `main` |
| `zumberline-deploy v1.0` | Despliega una versión etiquetada (vuelta atrás manual) |
| `cat /var/log/zumberline-deploy.log` | Histórico de despliegues |

El script descarga, instala dependencias, reinicia y comprueba `/salud`. **Si la nueva versión no arranca, vuelve sola a la anterior.** No toca ni la configuración ni los datos.

* **No editéis código en el servidor**: el despliegue descarta cambios locales. Todo pasa por git.
* Si cambia la plantilla `zumberline.env.example` (variable nueva), hay que añadir esa variable a mano en `/etc/zumberline/zumberline.env`.
* Si cambian `zumberline.service` o `apache-banca.conf`, se vuelve a ejecutar `instalar.sh`.

---

## 9. Gestión de secretos

| Secreto | Dónde vive | Cómo sustituirlo si se filtra |
|---|---|---|
| `MKD_CLIENT_SECRET` | `/etc/zumberline/zumberline.env` | Pedir uno nuevo al profesorado, editar el fichero y `systemctl restart zumberline` |
| `OIDC_CLIENT_SECRET` | ídem | Keycloak → cliente → *Credentials → Regenerate*, editar el fichero y reiniciar |
| `SECRET_KEY` | ídem | Borrar el valor (dejar `SECRET_KEY=`), ejecutar `instalar.sh` y reiniciar. Se cierran todas las sesiones |
| `AUDIT_HMAC_KEY` / `DATA_ENCRYPTION_KEY` | ídem | Archivar primero `audit.db` (está firmado y cifrado con ellas), luego regenerar igual que `SECRET_KEY` |
| Clave RSA de firma | `/var/lib/zumberline/report_signing_key.pem` | Moverla a otro sitio y ejecutar `instalar.sh`, que genera una nueva |
| Password de `svc-keycloak` | LDAP + Keycloak | `ldappasswd` y actualizar la federación en Keycloak |
| `ca.key` / claves `vmXX.key` | Solo en las VMs | Volver a ejecutar `generar_pki.sh` (borrando `ca.key` si la comprometida es la CA) y redistribuir |

Ningún secreto está en git, en el navegador ni en los logs.

## 10. Comprobaciones rápidas (evidencias)

```bash
# HTTPS y certificado de la app y de Keycloak (sin -k: la validación debe pasar)
curl -sv https://banca.zumberline.local/salud 2>&1 | grep -E "SSL connection|subject|issuer|HTTP/"
curl -s https://sso.zumberline.local:8443/realms/zumberline/.well-known/openid-configuration | head -c 300
openssl s_client -connect banca.zumberline.local:443 -tls1_1 </dev/null   # debe FALLAR (TLS < 1.2)
# La app no es accesible directamente desde fuera
ss -ltnp | grep 8000          # 127.0.0.1:8000
# Secretos fuera de git y de los logs
git -C /opt/zumberline/app ls-files | grep -Ei "\.env$|\.pem|\.db" || echo "OK: nada sensible en git"
journalctl -u zumberline | grep -i "secret" || echo "OK: sin secretos en logs"
```

## 11. Problemas frecuentes

| Síntoma | Causa probable |
|---|---|
| `ConfigError` en `journalctl` | Falta una variable en `zumberline.env` (el mensaje dice cuál) |
| `SSLError ... certificate verify failed` hacia Keycloak | La CA no está en la .73 (`update-ca-certificates`) o el nombre no coincide con el certificado |
| Keycloak: `Invalid parameter: redirect_uri` | La redirect URI del cliente no es exactamente `https://banca.zumberline.local/sso/callback` |
| Login correcto pero "acceso denegado" | El usuario no está en ningún grupo `zl-*`, o falta el mapper `groups` (Full group path debe estar OFF) |
| `issuer mismatch` | `OIDC_ISSUER` no coincide con el `hostname` de Keycloak (ojo con `:8443`) |
| Keycloak no conecta con LDAP | Falta `truststore-paths` o la URL no usa el nombre del certificado (`ldap.zumberline.local`) |

---

## 12. Portal corporativo (`https://portal.zumberline.local`)

Punto de entrada único. Pide iniciar sesión en Keycloak y muestra un botón por aplicación. Los botones de las aplicaciones a las que el usuario no tiene acceso salen **en gris** y no son enlaces. El portal **solo orienta**: cada aplicación vuelve a comprobar el acceso en su servidor.

| Pieza | Valor |
|---|---|
| Código | `portal/` + `portal_wsgi.py` (mismo repositorio y entorno Python que la banca) |
| Servicio | `zumberline-portal` → waitress en `127.0.0.1:8010` |
| Configuración | `/etc/zumberline/portal.env` (plantilla `deploy/debian/portal.env.example`) |
| Apache | `zumberline-portal.conf`, certificado `vm73` (incluye `portal.zumberline.local`) |
| Cliente Keycloak | `zumberline-portal`: confidencial, Standard flow, PKCE S256, mapper `groups` |

Acceso por botón (configurable en `portal.env`):

| Botón | Destino | Grupos que dan acceso |
|---|---|---|
| App bancaria | `https://banca.zumberline.local/sso/login` | `banca_gestion`, `banca_consulta` |
| Gestión de calidad | `https://10.11.0.73/wp-login.php` | `admin_tecnico`, `responsable_calidad`, `responsable`, `usuario` |

Cliente en Keycloak (realm `zumberline` → *Clients → Create client*):

* **Client ID:** `zumberline-portal`. **Client authentication:** ON. Solo **Standard flow**.
* **Root URL:** `https://portal.zumberline.local`. **Valid redirect URIs:** `https://portal.zumberline.local/callback`.
* **Valid post logout redirect URIs:** `https://portal.zumberline.local/adios`. **Web origins:** `https://portal.zumberline.local`.
* *Advanced* → PKCE `S256`. *Client scopes → dedicated* → mapper **Group Membership** con claim `groups` y Full group path OFF.
* *Credentials* → secreto en `OIDC_CLIENT_SECRET` de `/etc/zumberline/portal.env`.

`zumberline-deploy` actualiza y comprueba los dos servicios a la vez.
