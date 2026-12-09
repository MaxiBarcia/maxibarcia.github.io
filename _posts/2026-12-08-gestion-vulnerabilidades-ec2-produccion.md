---
title: "Gestión de vulnerabilidades en una EC2 de producción: de 55 parches pendientes a un vector cerrado"
description: "Ciclo completo de gestión de vulnerabilidades sobre una instancia EC2 real: inventario de versiones, SCA con Trivy, SAST con Semgrep, priorización por explotación real y no por CVSS, remediación verificada y el error propio que costó 47 minutos de caída."
project: "Hardening de una EC2 de producción"
platform: "Ubuntu 26.04 LTS / nginx 1.28.3 / PHP-FPM 8.5.4 / Cloudflare"
os: "Linux (Ubuntu 26.04 Resolute) · EC2 t3.micro"
categories: [soc, blueteam, hardening]
tags:
 - gestiondevulnerabilidades
 - sca
 - sast
 - trivy
 - semgrep
 - hardening
 - linux
 - aws
 - kernel
 - cve

hashtags:
 - "#BlueTeam"
 - "#Hardening"
 - "#VulnerabilityManagement"
 - "#SCA"
 - "#SAST"
 - "#AWS"

toc_label: "Contenido"
toc_sticky: true
---

**Alcance: una instancia de producción · Hallazgos: 5 · Explotables: 1 · Estado: remediado y verificado**

| Campo | Valor |
| --- | --- |
| Caso | VM-2026-001 |
| Técnico | Maximiliano Barcia |
| Activo | 1 instancia EC2 `t3.micro`, Ubuntu 26.04 LTS, Cloudflare delante |
| Ventana | 2026-12-08, 14:17 → 15:24 UTC |
| Herramientas | `dpkg-query`, `apt`, `journalctl`, `nginx -T`, **Trivy**, **Semgrep**, `pro security-status`, `curl` |
| Resultado | 55 → 0 parches pendientes · kernel activado · vector del CVE crítico cerrado |

> **Método:** todo lo que sigue es **observado** y tiene el comando que lo produjo. Si no hay salida, se
> escribe "pendiente", no "aparentemente".

---

# 1. Resumen ejecutivo

Cinco hallazgos sobre cinco componentes. **Uno solo era explotable**, y era el que menos se nombraba.

| # | Componente | CVE / problema | ¿Aplicaba? | Acción | Estado |
| --- | --- | --- | --- | --- | --- |
| H1 | nginx `1.28.3` | `CVE-2026-123007` / `123633` (nginx2root, 9.2) | **No**, por dos razones | ninguna | ya parcheado + HTTP/2 apagado |
| H2 | Apache | `CVE-2026-119618` (9.8) | **No** | ninguna | no instalado |
| H3 | PHP `8.5.4` | `CVE-2026-109618` / `109619` (php2shell, 9.2, KEV) | **Sí** | se cerró el vector | mitigado y verificado |
| H4 | Kernel | **8 kernels de seguridad instalados y nunca activados** | **Sí** | 55 paquetes + reinicio | remediado |
| H5 | Certificados | un subdominio vencido rompía `certbot.service` | **Sí** | borrado + verificación | remediado |

**La versión no es el veredicto: la configuración sí.** nginx estaba dentro del rango de dos RCE 9.2 y aun
así no era explotable, porque el backport ya estaba publicado **y** HTTP/2 estaba apagado en toda la
configuración activa (`nginx -T | grep -c http2` → **0**). Dos barreras independientes para el mismo vector.

![Mapa de defensa en profundidad: siete capas y el estado de cada una](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/00-mapeo.jpeg)

---

# 2. El método: cuatro preguntas antes de tocar nada

1. **¿El componente está en uso?** No la versión: la funcionalidad.
2. **¿La rama está afectada?** El backport del mantenedor, no el número upstream.
3. **¿El vector es alcanzable?** La configuración activa, no la del repositorio.
4. **¿Qué evidencia tengo de que la corrección funciona?** Una prueba funcional, no un escaneo.

Estas cuatro preguntas evitaron dos remediaciones inútiles (nginx y Apache) y encontraron la única que
importaba (PHP). Un CVSS 9.8 en un componente que no está en uso se cierra como "no aplica" **con
evidencia**; un 7.5 con exploit en KEV y expuesto a internet va primero.

---

# 3. Inventario: lo que de verdad corre

| Componente | Observado | Cómo |
| --- | --- | --- |
| SO | Ubuntu 26.04.1 LTS `resolute` | `lsb_release -ds` |
| Kernel en ejecución | `7.0.0-1006-aws` → luego `1021` | `uname -r` |
| Uptime inicial | **119 días** | `uptime -s` |
| nginx | `1.28.3-2ubuntu1.14` | `dpkg-query` |
| HTTP/2 | **0 directivas** en la config activa | `nginx -T \| grep -c http2` |
| PHP | `8.5.4-0ubuntu1.6` (CLI y FPM) | `php -v` |
| Paquetes pendientes | **55** | `apt list --upgradable` |
| Arranques registrados | **2 en toda la vida de la máquina** | `journalctl --list-boots` |

Ese último dato es el informe entero: una máquina que lleva 119 días sin reiniciar es una máquina que lleva
119 días sin aplicar ningún parche de kernel.

![Inventario: versión instalada contra versión en ejecución, y el histórico de kernels](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/02-inventario.jpeg)

---

# 4. El hallazgo que no era un CVE

El kernel es el único paquete que no se activa con un `reload` ni con `needrestart`. Hasta que la máquina no
reinicia, el binario en memoria sigue siendo el viejo.

| Kernel | Instalado | Activado |
| --- | --- | --- |
| `1006` | 2026-06-04 | 2026-08-10 (el arranque de 119 días) |
| `1010` | 2026-08-11 | **nunca** |
| `1011` | 2026-08-22 | **nunca** |
| `1012` | 2026-09-06 | **nunca** |
| `1013` | 2026-09-24 | **nunca** |
| `1014` | 2026-10-07 | **nunca** |
| `1016` | 2026-11-03 | **nunca** |
| `1017` | 2026-11-12 | **nunca** |
| `1018` | 2026-11-24 | **nunca** |
| `1021` | 2026-12-08 | 2026-12-08 |

**Ocho kernels de seguridad, cuatro meses, ninguno en vigor.** Y el sistema "parecía" al día:
`unattended-upgrades` estaba activo, con 20 ejecuciones de apt en la última semana y el mensaje
*"No packages found that can be upgraded unattended"*. Era verdad: no había nada **de seguridad** pendiente.
El hueco no era aplicar, era **activar**.

La prueba visible existía y nadie la miró: `/var/run/reboot-required` acumulaba kernels que ya ni siquiera
estaban en `/boot` porque `autoremove` los había purgado. Un aviso de cuatro meses referenciando paquetes
borrados.

> **Parche instalado no es parche aplicado.**

---

# 5. El único vector real, y cómo se cerró

La aplicación interna subía fotos y firmas por `multipart/form-data`, que es exactamente la vía del CVE del
parser de PHP. Y ese parser corre **antes del login**: la contraseña del panel no era defensa.

Primero se intentó mitigar sin quitar la función (topes de parseo). Después se decidió lo correcto: **la
función no se necesita, se elimina**. Tres capas, de dentro hacia fuera:

1. **Aplicación:** release nueva sin la función — fuera el manejador de subida, la ruta `action=upload`, la
   ruta `action=media`, el panel de fotografías, el formulario de firma y la galería. Validado con `php -l`
   y `node --check`.
2. **nginx:** `if ($http_content_type ~* "^multipart/form-data") { return 415; }` — se corta antes de PHP, el
   parser nunca ve el cuerpo.
3. **PHP-FPM:** `file_uploads=off` en el pool, más `max_input_vars=300`, `post_max_size=10M`,
   `memory_limit=128M`.

| Prueba | Resultado |
| --- | --- |
| `GET` de la aplicación | **200** |
| `POST` multipart | **415** |
| `POST` JSON | **200** |
| `action=upload` por JSON | **404** (ruta eliminada) |
| `app.js` servido | **0** coincidencias de `photo-form` / `function upload` |
| Unidades fallidas | **0** |

![Mitigación en vigor: bloqueo multipart en nginx, pool sin subidas y release activa](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/03-mitigacion.jpeg)

Antes de activar, se comprobó que los otros dos scripts que usan `FormData` solo lo usan para **leer
campos** y envían JSON. Sin esa verificación, el bloqueo habría roto el cambio de contraseña.

---

# 6. SAST: cuatro hallazgos, cuatro falsos positivos

Semgrep en contenedor, 46 archivos, 244 reglas, **4 hallazgos**. Los cuatro se descartaron con evidencia, no
con opinión:

- `tainted-filename` en `index.php:76`: el nombre del archivo **no lo pone el cliente**. Se genera como
  `bin2hex(random_bytes(16)) . '.jpg'` y el identificador se valida contra `^[a-f0-9]{32}$`.
- 3 × `echoed-request` (`sales.php:105`, `index.php:45`, `index.php:79`): la salida es `application/pdf`, no
  HTML, y FPDF escapa en `_escape()`.

**El autofix que proponía la herramienta (`echo htmlentities($pdf)`) habría corrompido el PDF.** El escáner
no distingue un contexto de otro: eso lo pone la cabeza.

![SAST con Semgrep: 4 hallazgos, todos falsos positivos con evidencia](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/01-sast.jpeg)

> En las capturas, las rutas, el nombre del host y los identificadores de infraestructura están
> **normalizados**: son las mismas salidas, con los datos del entorno sustituidos por genéricos.

---

# 7. El error que me costó 47 minutos

La primera mitigación se aplicó creyendo un **"0 coincidencias"** de `grep` que no se reprodujo al repetirlo
por segundo método (hoy da **5**). La aplicación sí usaba multipart. Resultado: la subida de fotos y firmas
estuvo caída **47 minutos** en producción (14:22 → 15:09), sin pérdida de datos porque la petición no llegaba
a PHP. Revertido el mismo día.

Tres reglas que quedan:

1. **Un `0` que no se reproduce no es evidencia.** Un conteo de 0 archivos sobre una aplicación de 29
   archivos debería hacer saltar la alarma antes, no después.
2. **`find` no sigue symlinks; `grep -r` sí.** Un despliegue con `current -> releases/...` se escanea con
   `find -L`, o el resultado es 0 y la conclusión es falsa.
3. **El escáner no valida el remedio.** Semgrep leyó el bloqueo de `multipart` y no dijo nada: la
   herramienta que detecta no es la que confirma. Lo cazó una prueba funcional.

---

# 8. El marco: severidad, SLA y excepciones

Un hallazgo no vale por su CVSS, vale por su explotación real y su alcanzabilidad.

| Clase | Criterio | Mitigación | Remediación |
| --- | --- | --- | --- |
| **S1** | En KEV, expuesto a internet y alcanzable | **72 h** | **7 días** |
| **S2** | Crítica (≥9.0) sin exploit conocido, o KEV sin exposición | 7 días | 30 días |
| **S3** | Alta (7.0–8.9) | 30 días | 30 días |
| **S4** | Media (4.0–6.9) | — | 90 días |
| **S5** | Baja e informativas | — | próximo ciclo |
| **S6** | Sin parche del fabricante | mitigación documentada | revisión cada 30 días |

**Métricas con fecha, no impresiones:** tiempo de exposición — PHP **48 días**, kernel `1018` **14 días**,
kernel `1010` **119 días**. Cumplimiento de SLA: **0 de 3** hallazgos S1/S2 dentro de plazo. Ese cero es el
dato más útil del informe, porque mide el programa y no el trabajo de un día.

**Once excepciones registradas**, cada una con dueño, fecha de revisión y condición de cambio. Ejemplos: PHP
sin parche del fabricante (revisión 2027-01-08, se cierra si aparece el paquete o se migra a contenedor),
`ufw` inactivo (2026-12-20), 7 parches retenidos por ESM-apps (son herramientas de build, no servicios
publicados). **Sin dueño ni fecha de revisión, el riesgo no está aceptado: está olvidado.**

**Recurrencia:** diario automático (`unattended-upgrades`); semanal (`uname -r` contra instalado,
`reboot-required`, `systemctl --failed`, `certbot renew --dry-run`, Trivy); mensual (SAST/DAST y revisión de
excepciones); trimestral (alcance y SLA). Un programa que depende de que alguien se acuerde no es un
programa.

---

# 9. Los controles de borde, verificados

La primera versión de este informe cerraba Cloudflare como **pendiente**. No lo estaba: ya había
controles configurados. Lo que faltaba era **verificarlos y documentarlos**, y eso se hizo el 9-dic.

Sobre la fecha: el panel indica que el modo de cifrado se cambió *«71 days ago»*, es decir el
**2026-09-29**. Lo que sigue no es una configuración nueva hecha para el informe; es lo que ya estaba
en vigor, medido.

## Estado de los módulos gestionados

Plan **Free**. Cinco de los siete módulos en *All running*:

| Módulo | Estado |
| --- | --- |
| Web application exploits (WAF gestionado) | **All running** |
| DDoS attacks | **All running** |
| Bot traffic | **All running** |
| API abuse | **All running** |
| Fraud protection | **All running** |
| Client-side abuse | 0/1 (parcial, límite del plan) |
| Precursor | 0/1 (parcial, límite del plan) |

![Panel de seguridad: cinco de siete módulos gestionados activos y el reparto de tráfico de 30 días](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/05-cloudflare-security.png)

## El modo de cifrado, y por qué importa

**`Full (strict)`.**

En modo *Flexible* o *Full* a secas, Cloudflare acepta cualquier certificado del origen, incluido uno
autofirmado o uno puesto por un atacante en el camino. El candado que ve el navegador describe el tramo
visitante → Cloudflare y **no dice nada** sobre el tramo Cloudflare → instancia. `Full (strict)` exige que
el certificado del origen sea válido y coincida con el hostname.

Eso es lo que convierte la renovación de `certbot` (hallazgo H5) en un **control efectivo** y no en un
trámite: si el certificado vence o deja de validar, el borde deja de servir la web en lugar de degradarse
en silencio.

![SSL/TLS en modo Full (strict) y reparto de versiones de TLS en las últimas 24 horas](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/06-cloudflare-ssl.png)

**Tráfico por versión de TLS (24 h):** TLS 1.3 → 119 · TLS 1.2 → 4 · **sin TLS → 39**.

Esas 39 peticiones sin cifrar son el hallazgo **H6**, nuevo y abierto: el puerto 80 sigue recibiendo
tráfico. No es grave en este caso —el contenido es público y no hay formulario en esa ruta— pero es una
petición que cruza Internet en claro y un puerto que no hace falta tener abierto.

## Reglas propias y rate limiting

![Reglas personalizadas de WAF y la regla de rate limiting, con sus eventos](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/07-cloudflare-reglas.png)

| # | Regla | Condición | Acción | Eventos |
| --- | --- | --- | --- | --- |
| 1 | Block common exploit paths | ruta con `/.env` y similares | **Block** | **6** |
| 2 | Block unnecessary HTTP methods | método fuera de GET, HEAD, POST, OPTIONS | **Block** | 0 |
| 3 | Block unexpected hostnames | hostname distinto de los tres del dominio | **Block** | 0 |
| 4 | Managed Challenge | país ≠ ES **y** no es bot conocido | **Challenge** | **81** |
| 5 | Rate limit excessive page requests | ruta que empieza en `/` y no es bot verificado | **Block** | 0 · activa |

Tres de estas reglas son defensa en profundidad de verdad, no decoración:

- La **1** bloquea el sondeo de `/.env`, que es de los primeros requests de cualquier escaneo
  automatizado. **6 eventos** significa que alguien lo intentó y no llegó al origen.
- La **2** cierra métodos que nginx podría aceptar y que ninguna parte de la aplicación usa.
- La **3** impide *host header injection* y el alojamiento de otro dominio apuntando a esta IP.

La **4** es una decisión de negocio bien tomada: desafía fuera de España en lugar de bloquear. Un usuario
con navegador pasa; un script no. **81 eventos** en el periodo.

El **rate limiting** está activo, pero es el mínimo del plan: 1 de 1 reglas, y el panel ofrece
*Upgrade plan*. Cubre el caso genérico y no las rutas críticas, que es donde se concentra la fuerza bruta.
Se acepta con motivo: el vector real de este servidor (el CVE de PHP) se cerró en nginx, y el volumen
actual no lo justifica.

## El reparto del tráfico: 87 % mitigado

![Tráfico de los últimos 30 días: peticiones mitigadas, servidas por Cloudflare y servidas por el origen](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/04-cloudflare-overview.png)

| Bucket | Peticiones | % |
| --- | --- | --- |
| **Mitigado por Cloudflare** | **15,86 k** | **87,2 %** |
| Servido por el origen | 1,93 k | 10,6 % |
| Servido por Cloudflare (caché) | 400 | 2,2 % |
| **Total (30 días)** | **18,19 k** | — |

**Nueve de cada diez peticiones a este dominio no llegan a la instancia.** Ese es el dato que ordena la
conversación sobre el borde, y también la respuesta a una pregunta que el informe dejaba sin explicar: por
qué los logs de nginx no muestran escaneos. No es que no ocurran: es que no llegan.

Un detalle de analítica que no se publica con detalle: **una sola dirección de origen generó 2,83 k
peticiones en 30 días**, el 15,6 % del total del dominio. Eso no es un cliente. Es un raspador, y es
también la razón por la que el tráfico «humano» de este dominio es una fracción pequeña de lo que el panel
cuenta.

## Lo que queda de esta fase

| Punto | Estado |
| --- | --- |
| Cifrado | **Full (strict)** — verificado |
| Reglas propias | 3 block + 1 challenge — activas, con eventos |
| Rate limiting | activo, 1/1 (tope del plan Free) |
| Módulos gestionados | 5 de 7 |
| **H6: puerto 80** | **abierto** — 39 peticiones sin TLS en 24 h. Falta verificar la redirección forzada y el Security Group |

# 10. Lo que quedó abierto

| Fase | Qué falta | Estado |
| --- | --- | --- |
| **F1** | Cloudflare: WAF gestionado, DDoS, bots, rate limiting y cifrado | **verificado el 9-dic** (§9) — queda **H6: puerto 80** abierto |
| **F2** | `ufw` default deny, 80/443 solo rangos de Cloudflare, `fail2ban`, SSH sin root ni password | diferido por decisión del dueño: el Security Group y Cloudflare alcanzan. Aceptado con revisión 2027-01-15 |
| **F3** | EDR (Wazuh o Velociraptor, el que entre en 908 MB) | bloqueado por un conflicto de red del laboratorio |
| — | PHP en contenedor (el fix real del CVE) | el fabricante de la distro no publica la versión corregida |
| — | Higiene: kernels viejos, imágenes Docker sin uso, swap, timer duplicado de certbot | no es riesgo explotable, es superficie y disco |

**Riesgo residual aceptado, con nombre y fecha:** 7 paquetes retenidos por `esm-apps`. Queda registrado como
excepción, no como "0 vulnerabilidades".

---

# 11. Lecciones

1. **La versión no es el veredicto; la configuración sí.** Dos CVE 9.2 no aplicaban; el que aplicaba no era
   el más comentado.
2. **Parche instalado no es parche aplicado.** Ocho kernels en disco y uno solo en memoria.
3. **El vector estaba antes del login.** Autenticación y contraseña no protegen lo que corre antes de ellas.
4. **Quitar la función vale más que protegerla.** Si no se necesita, no se mitiga: se elimina.
5. **El error propio es parte del informe.** La mitigación equivocada y sus 47 minutos valen más que las
   cinco que salieron bien, porque dejan reglas.
6. **La herramienta que detecta no es la que confirma.** El SAST propuso un autofix que rompía la salida; la
   prueba funcional fue la que decidió.

---

# Anexo: los comandos

```bash
# inventario: instalado contra en ejecución
uname -r; uptime -s; lsb_release -ds
dpkg-query -W -f='${Package} ${Version}\n' nginx php8.5-fpm openssl libc6 systemd
apt-cache madison php8.5-fpm; apt list --upgradable | grep -c upgradable
journalctl --list-boots --no-pager
sudo zgrep -h 'install linux-image' /var/log/dpkg.log* | cut -d' ' -f1,2,4 | sort -u
sudo nginx -T | grep -c http2
```

```bash
# SCA y secretos, sin instalar nada en el host
docker run --rm -v /:/host:ro aquasec/trivy:latest fs \
  --scanners vuln,secret --quiet /host/srv/app-interna/current
pro security-status
```

```bash
# SAST: --config=auto exige métricas activas y falla
docker run --rm --memory=520m -v /srv/app-interna/current:/src:ro \
  semgrep/semgrep:latest semgrep scan \
  --config p/php --config p/security-audit --metrics=off /src
```

```bash
# el symlink: find NO lo sigue, find -L sí
find    /srv/app-interna/current -name '*.php' | wc -l   # 0
find -L /srv/app-interna/current -name '*.php' | wc -l   # 29
```

```bash
# verificación de la mitigación
curl -sk -o /dev/null -w '%{http_code}' -H 'Host: app.local' https://127.0.0.1/app/
curl -sk -o /dev/null -w '%{http_code}' -H 'Host: app.local' \
  -F 'file=@/etc/hostname' 'https://127.0.0.1/app/index.php?action=upload'   # 415
systemctl --failed --no-pager --no-legend
```
