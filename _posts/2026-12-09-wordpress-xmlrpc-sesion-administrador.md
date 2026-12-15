---
title: "WordPress comprometido en 40 minutos por XML-RPC: el SIEM no vio nada"
description: "Corpus de laboratorio: 4.799 peticiones a xmlrpc.php, una sesión de administrador, 364 páginas del panel y una sonda de webshell. Un compromiso de 40 minutos que el SIEM no alertó, y por qué."
project: "SOC - análisis de tráfico web y detección"
platform: "WordPress 6.9.4 / Apache 2.4.58 / Wazuh 4.14.3"
os: "Linux (Ubuntu)"
categories: [soc, wazuh, blueteam]
tags:
 - wordpress
 - xmlrpc
 - wazuh
 - siem
 - dfir
 - threathunting
 - mitreattack
 - bruteforce
 - webshell
 - blueteam
 - triage

hashtags:
 - "#WordPress"
 - "#Wazuh"
 - "#SIEM"
 - "#BlueTeam"
 - "#SOC"
 - "#ThreatHunting"
 - "#MITREATTACK"
 - "#DFIR"

toc_label: "Contenido"
toc_sticky: true
image:
  path: /assets/img/SOC/wordpress-xmlrpc-09-12-26/banner.jpg
  alt: "Report cover: a full WordPress admin session in forty minutes, and zero alerts on the breach"
---

**Ventana 40 min 34 s · 6.644 líneas · 6.638 peticiones · 42 alertas del SIEM · 0 del compromiso · Veredicto `TP-CONFIRMADO` + `GAP-DETECCIÓN`**

> **Sobre el corpus.** El análisis se hace sobre un **corpus de laboratorio**: la captura de un pentest,
> reproducida en un laboratorio propio. No es tráfico en vivo ni un activo del que seamos responsables.
> Los identificadores del caso son los del corpus.

| Campo | Valor |
|---|---|
| ID del caso | `SOC-20261116-001` |
| Analista | L1 (ejercicio del 2026-11-16) |
| Revisión | Independiente, 2026-12-14: ronda 1 **NO APTO** (17 hallazgos), ronda 2 **APTO**. No la hizo el auditor del sistema, que está sin motor: fue un revisor en contexto aparte. La ronda 3 del informe interno **no se ejecutó**: el auditor del sistema está sin motor |
| Confianza | **media**, por dos razones: las alertas y sus campos están verificados sobre el índice del manager, y el recorte de 6.644 líneas y el denominador de 304 son **declarados** porque el corpus crudo no se reabrió en esta revisión. A eso se suman las dos hipótesis que el caso deja abiertas: el origen interno y la propiedad del segmento |
| Fechas | evento 2026-03-13 · ingesta en el SIEM 2026-11-13 · primera publicación 2026-12-09 · esta versión 2026-12-15 |

## 1. Resumen ejecutivo

El 13 de marzo de 2026, entre las 15:04 y las 15:44 (UTC-9), un host **del mismo segmento** que el
servidor atacó una instalación de WordPress. Primero la reconoció de forma automatizada y consiguió que
le sirviera un archivo de depuración; después lanzó **4.799 peticiones a la interfaz XML-RPC**, que es
el mecanismo de fuerza bruta por lotes de WordPress. A las 15:17 **quedó con una sesión autenticada**,
que usó para recorrer **364 páginas del panel de administración**, abrir el plugin de gestión de
archivos y **probar una webshell** (`404.php?cmd=id`, dos veces, sin éxito porque el archivo no
existía). La sesión seguía activa en la última línea de la ventana analizada.

El sistema de detección **no emitió ninguna alerta sobre el acceso**. Su regla web solo reacciona a
respuestas de error (`4xx`). Las 42 alertas reales describen el reconocimiento fallido, no el
compromiso. El caso se detectó **por revisión manual del log**, no por la cola de alertas.

Ese es el hallazgo que este trabajo intenta explicar: no «un WordPress fue comprometido», sino **por
qué un ruleset que funcionaba correctamente era estructuralmente incapaz de verlo**.

| | |
|---|---|
| **Confidencialidad** | Comprometida: sesión autenticada y recorrido completo del panel |
| **Integridad** | En riesgo, no confirmada: sin FIM ni acceso al servidor |
| **Severidad** | Alta |
| **Estado** | Cerrado en análisis. Las acciones de §9 son un ejercicio, no órdenes ejecutables |
| **Lo que falta** | Log de autenticación de WordPress, FIM, cuerpo de los POST, logs del host de origen |

## 2. Alcance y activo

| Campo | Valor | Categoría |
|---|---|---|
| Host | `wp-lab.test` — `203.0.113.10` — puerto 8080 | observado |
| Rol | Servidor web de aplicación (WordPress) | observado |
| Producto | Apache **2.4.58 (Ubuntu)**, WordPress **6.9.4**, plugin `wp-file-manage` | observado (indirecto) |
| Origen | `203.0.113.23` | observado |
| Relación de red | mismo /24 que el servidor, sin máscara declarada en la fuente | estimado |
| Ventana analizada | 2026-03-13 15:04:02 → 15:44:36 (**UTC-9**) = 40 min 34 s | observado |
| Ventana equivalente UTC | 2026-03-14 00:04:02 → 00:44:36 | derivado |
| Recorte | `source.log`, **6.644 líneas** | observado |
| Corpus original | 1.883.512 líneas, 13 al 17 de marzo | observado |
| Cobertura del corpus | **0,35 %** de las líneas | derivado |
| Ingesta en el SIEM | 2026-11-13 15:39:52 → 15:39:55 UTC | observado |
| Baseline del activo | **no disponible** | pendiente |

Dos datos que no vienen de un supuesto. **La versión de Apache** sale de una línea del propio log
—`"Apache/2.4.58 (Ubuntu) (internal dummy connection)"`, 6 ocurrencias—: es el servidor
identificándose a sí mismo. Y **la duración real** no es «una hora»: son 40 min 34 s, y son la primera
y la última línea del archivo. De ese número dependen todos los denominadores de §6.

La categoría `observado (indirecto)` es literal: **la versión de WordPress** sale de `?ver=6.9.4` en los
recursos que sirve el propio sitio, no de un inventario. Y el slug del plugin es el que aparece en la
ruta (`wp-content/plugins/wp-file-manage/`); el plugin público se distribuye como `wp-file-manager`, así
que no se usa ese nombre como indicador sin verificarlo antes.

![Topología del caso: el origen, el servidor WordPress, el access.log y la cadena de ingesta hasta el dashboard](/assets/img/SOC/wordpress-xmlrpc-09-12-26/fig-05-arquitectura.png)

## 3. Qué pasó

Hora del evento, UTC-9.

| Hora | UTC | Hito | Qué ocurrió |
|---|---|---|---|
| 15:04:02 | 00:04:02Z | preparación | `curl`: 301 + **8 POST a `xmlrpc.php`** → 200 |
| 15:08:20 | 00:08:20Z | **hallazgo** | **`debug.log` → 206, 651 bytes servidos** |
| 15:08–15:09 | 00:08–00:09Z | intento | **4.773 POST a `xmlrpc.php`** en dos minutos (WPScan) |
| 15:11–15:12 | 00:11–00:12Z | intento | 2 POST a `xmlrpc.php` con Firefox, en paralelo al escaneo |
| **15:17:22** | **00:17:22Z** | **éxito** | **`POST wp-login.php` → 302 (1.416 bytes)** |
| 15:17:27 | 00:17:27Z | acción posterior | panel `wp-admin/` → 200 (41.924 bytes) |
| 15:18–15:44 | 00:18–00:44Z | acción posterior | **364 páginas del panel → 200** + 6 × `wp/v2/users/me` |
| 15:21:17 | 00:21:17Z | acción posterior | `site-editor.php` → 302 (edición de plantillas) |
| **15:24:07 y 15:24:50** | 00:24Z | **intento de ejecución** | **`404.php?cmd=id` → 404 (dos veces, con `curl`)** |
| 15:29:33 | 00:29:33Z | acción posterior | `admin.php?page=wp_file_manager` → 200 + 8 × `mk_file_folder_manager` |
| **15:44:36** | **00:44:36Z** | cierre | último POST `admin-ajax.php` → 200: **la sesión seguía activa** |

**Cadena:** intento distribuido en tres herramientas → éxito → operación autenticada extensa → intento
de webshell. Mismo origen, mismo activo, sin corte.

La fuerza bruta no la hizo una herramienta, sino **tres**: 4.773 peticiones de WPScan, **24 de `curl`
en tres ráfagas de 8** (15:04:02, 15:04:19 y 15:14:36) y 2 de Firefox, todas a `xmlrpc.php`. Atribuir las 4.799 a WPScan es el error que se comete cuando se
mira el User-Agent dominante y no se cruza con la URL.

**El ruido duró dos minutos; el acceso, veintisiete.** Ese reparto explica el resto: el SIEM estaba
mirando exactamente el tramo ruidoso. El escaneo produjo además **48 respuestas `404` de WPScan** sobre
`wp-admin/`, más las 2 sondas de `curl`; pero eso ya no era la señal: lo que vino después fueron
**364 páginas con `200`** de un navegador que había entrado con credenciales válidas.

![La ventana de 40 minutos en proporción al tiempo: 4.773 peticiones en dos minutos, y 27 minutos de sesión en los que casi todo respondió 200](/assets/img/SOC/wordpress-xmlrpc-09-12-26/fig-03-ventana.png)

## 4. Evidencia

| Tipo | Valor | Categoría |
|---|---|---|
| IP origen | `203.0.113.23`, mismo /24 que el servidor | observado |
| UA reconocimiento | `WPScan v3.8.28 (https://wpscan.com/wordpress-security-scanner)` | observado |
| UA operación | `Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0` | observado |
| UA sonda | `curl/8.18.0` | observado |
| Ruta fuerza bruta | `/wordpress/xmlrpc.php` — 4.799 POST | observado |
| Ruta autenticación | `/wordpress/wp-login.php` → 302 | observado |
| Ruta del panel | `/wordpress/wp-admin/` — 364 páginas con `200` | observado |
| Archivo expuesto | `/wordpress/wp-content/debug.log` → 206, 651 bytes | observado |
| **Sonda de webshell** | **`.../twentytwentyfour/404.php?cmd=id` → 404 ×2** | observado |
| Cuenta comprometida | no determinada | pendiente |

Tres líneas, tal cual, con la IP y el hostname normalizados a rangos de documentación:

```
203.0.113.23 - - [13/Mar/2026:15:08:20 -0900] "GET /wordpress/wp-content/debug.log HTTP/1.1" 206 651 "http://wp-lab.test:8080/wordpress/" "WPScan v3.8.28 (https://wpscan.com/wordpress-security-scanner)"
203.0.113.23 - - [13/Mar/2026:15:17:22 -0900] "POST /wordpress/wp-login.php HTTP/1.1" 302 1416 "http://wp-lab.test:8080/" "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
203.0.113.23 - - [13/Mar/2026:15:24:50 -0900] "GET /wordpress/wp-content/themes/twentytwentyfour/404.php?cmd=id HTTP/1.1" 404 437 "http://wp-lab.test:8080/wordpress/" "curl/8.18.0"
```

Un `302` en `wp-login.php` es **la firma de un login correcto** en WordPress: la aplicación rechaza con
`200` y mensaje de error, y con `302` manda al panel. Los 1.416 bytes son la respuesta con la cookie de
sesión. Alguien entró con credenciales válidas; no lo intentó.

### Mapeo MITRE ATT&CK

| Táctica | Técnica | ID | Evidencia | Categoría |
|---|---|---|---|---|
| Reconnaissance | Active Scanning: Vulnerability Scanning | `T1595.002` | 6.218 peticiones con UA `WPScan v3.8.28` | observado |
| Credential Access | Brute Force: Password Guessing | `T1110.001` | 4.799 POST a `xmlrpc.php` antes del éxito | estimado (media) |
| Initial Access | Valid Accounts | `T1078` | `302` en `wp-login.php` + panel de 41.924 B | observado |
| Discovery | File and Directory Discovery | `T1083` | 364 páginas de `wp-admin`, 8 × File Manager, `debug.log` | observado (resultado) |
| Execution / Persistence | Server Software Component: Web Shell | `T1505.003` | `404.php?cmd=id` → 404 ×2: **intento, no éxito** | observado (intento) |

Persistence, Privilege Escalation, Lateral Movement y Exfiltration se declaran **no observado**: este
corpus no puede responderlas y eso no es lo mismo que descartarlas. `T1505.003` se mapea como intento
porque la sonda devolvió `404`, aunque la capacidad de escribir archivos exista (plugin File Manager).

## 5. Por qué el SIEM no vio nada

Esta es la regla real, copiada del manager (Wazuh 4.14.3), dentro de `<group name="web,accesslog,">`.
Se omiten los bloques `<group>` de cada regla, que no cambian su comportamiento.

```xml
<rule id="31101" level="5">
  <if_sid>31100</if_sid>
  <id>^4</id>
  <description>Web server 400 error code.</description>
</rule>

<rule id="31151" level="10" frequency="14" timeframe="90">
  <if_matched_sid>31101</if_matched_sid>
  <same_source_ip />
  <description>Multiple web server 400 error codes from same source ip.</description>
  <mitre><id>T1595.002</id></mitre>
</rule>
```

**Qué detectó:** 14 respuestas 4xx del mismo origen en 90 s → escaneo automatizado. **Lo hizo bien.**
Esa regla describió exactamente lo que vio.

**Qué no podía detectar: el resultado.** La regla atómica solo reacciona a `^4`, es decir a **fallos**.
Todo lo que el atacante **logró** —`200`, `206`, `302`— quedó fuera del alcance del ruleset por diseño.
Resultado: cero alertas para el evento principal de un incidente confirmado.

![Las siete etapas del caso con la clase de respuesta que devolvió cada una: la regla del ruleset web solo evalúa las respuestas 4xx](/assets/img/SOC/wordpress-xmlrpc-09-12-26/fig-01-cadena.png)

> Un ruleset que solo mira errores mide la torpeza del atacante, no su éxito. Y un atacante competente
> es, por definición, el que deja de producir errores.

El hallazgo central no depende de mirar el log: **si `31108` asigna nivel 0 a todo `2xx`/`3xx` y
`logall` está en `no`, ningún acceso exitoso puede generar alerta en este despliegue**, con
independencia de lo que el atacante haga. Aplicado al caso, que sí midió el log crudo:

| Actividad del compromiso | Requests | Estado | Alertas |
|---|---|---|---|
| Fuerza bruta XML-RPC | 4.799 `POST` | `200` | **0** |
| Login exitoso | 1 `POST wp-login.php` | `302` | **0** |
| Recorrido del panel | 364 `GET` | `200` | **0** |
| Acciones del plugin de archivos | 8 de 23 `POST admin-ajax.php` (`mk_file_folder_manager`) | `200` | **0** |
| Sonda de webshell | 2 `GET 404.php?cmd=id` | `404` | **0** (`31101` no está entre las 42) |
| Reconocimiento fallido | 304 `404` en total, sonda incluida | `404` | **42** (39 `31101` + 3 `31151`) |

**Ninguna actividad del compromiso generó una alerta.** Las 42 son todas de reconocimiento: llevan un
único User-Agent, el de WPScan, y las dos sondas de webshell —hechas con `curl`, y también `404`— no
aparecen entre ellas. El ataque exitoso fue invisible por construcción: no hay regla que mire un `2xx`. La sonda, en cambio, cayó dentro del ámbito de `31101` —es un `4xx`— y aun así no está entre las 42: se perdió en la cola del colector, que descartó 265 alertas en el turno.

![Cómo decide el ruleset: el evento se decodifica, cae en 31100 y se abre en dos ramas, los 4xx hacia 31101 y todo el tráfico exitoso hacia 31108, que es nivel 0](/assets/img/SOC/wordpress-xmlrpc-09-12-26/fig-06-reglas.png)

## 6. La medición

Dos métricas distintas que se confunden todo el tiempo.

| Métrica | Cálculo | Resultado | Qué significa |
|---|---|---|---|
| **Cobertura de eventos 4xx** | 42 alertas / 304 respuestas `404` | **13,8 %** | de los eventos que la regla *podía* ver, detectó 42 |
| **Ratio alerta / petición** | 42 alertas / 6.638 peticiones | **0,63 %** | cuánto ruido produce el ruleset por petición |

El 0,63 % **no es cobertura**. Confundir las dos cosas es cómo se llega a la frase «el SIEM detecta el
0,63 % de los ataques», que no significa nada.

**Por qué 42 y no 39.** En Wazuh, cuando una regla compuesta dispara, la alerta que se indexa es la
compuesta y no la atómica. Los tres requests que cruzaron el umbral de `31151` figuran como `31151` y
**no** como `31101`: son tres peticiones distintas, no tres alertas repetidas. La versión anterior de
este análisis publicaba 12,8 % (39/304) porque contaba solo la regla atómica.

![Reparto de las 6.638 peticiones: 304 son respuestas 4xx y de esas el colector entregó 42 alertas](/assets/img/SOC/wordpress-xmlrpc-09-12-26/fig-02-ceguera.png)

La escalada no es una coincidencia, es aritmética de múltiplos:

| Hecho | Valor |
|---|---|
| Requests `4xx` que dispararon alerta (de 304) | **42** |
| `frequency` de `31151` | **14** |
| Alertas nivel 10 emitidas | **3** |
| 42 / 14 | **3,0 exacto** |
| Disparos en las posiciones del replay | **14, 28 y 42** |
| Umbral real | **9,33 req/min sostenidos** |

Cada bloque de 14 `4xx` produce **una** alerta de nivel 10 y el contador vuelve a cero. Con 13 requests
no habría ninguna; con 41, dos. La detección de reconocimiento de este ruleset no pregunta «¿esto parece
un escáner?» sino «¿llegó a 14?». Y 9,33 req/min no es un umbral alto: un escaneo con `--throttle` o
`--max-threads 1` lo esquiva sin esfuerzo, que es justamente lo que hace un atacante que no quiere
alertar.

![Las dos métricas con sus denominadores: cobertura de 13,8 % sobre 304 respuestas 4xx, y ratio de 0,63 % sobre 6.638 peticiones](/assets/img/SOC/wordpress-xmlrpc-09-12-26/fig-04-dos-metricas.png)

## 7. Las reglas

Se escribieron ocho reglas (IDs 100200–100250) para tapar los huecos: fuerza bruta a `xmlrpc.php`,
login exitoso, acciones del plugin de archivos, lectura de `debug.log`, parámetros de ejecución de
comandos. **Ninguna se validó**, y una regla que no se probó no es una regla: es una hipótesis con
sintaxis XML.

La que sí se probó —activada el 2026-11-17 y **no re-verificada en esta sesión**— es más chica. La compuesta que la acompaña sigue sin medir:

```xml
<rule id="100110" level="12">
  <if_sid>31101,31108</if_sid>
  <match type="pcre2">(?i)\b(wpscan|nikto|sqlmap|nuclei|gobuster|ffuf|dirb|wfuzz|masscan|zgrab)\b</match>
  <description>Escaner de vulnerabilidades web identificado por User-Agent</description>
  <mitre><id>T1595.002</id></mitre>
  <group>web_scan,recon,scanner_ua,</group>
</rule>

<rule id="100111" level="10" frequency="20" timeframe="600">
  <if_matched_sid>31101</if_matched_sid>
  <same_source_ip />
  <description>Enumeracion web sostenida: multiples 4xx del mismo origen en 10 minutos</description>
  <mitre>
    <id>T1595.002</id>
  </mitre>
  <group>web_scan,recon,</group>
</rule>
```

**`100110` detecta un solo request, cualquiera sea el estado** —incluido el `200`, que era el agujero—.
**`100111` baja el umbral de 9,33 a 2 req/min** para el escaneo espaciado.

**El error que apareció al probar** es la parte que no se ve leyendo el XML. La primera versión de
`100110` colgaba de `31100`, con el razonamiento de que así evaluaría todo request. Falso: en la prueba
real, un `200` con UA de WPScan no disparó la regla nueva, disparó `31108`, que también es hija de
`31100` y matchea primero. En Wazuh, entre hermanas que matchean gana la primera del ruleset, y el
ruleset del producto se evalúa antes que las reglas locales. La corrección fue declarar los dos padres
explícitos: `if_sid 31101,31108`.

Tres casos por `wazuh-logtest`, con líneas reales salvo el segundo:

| Caso | Entrada | Esperado | Resultado |
|---|---|---|---|
| A | `404` real + `WPScan v3.8.28` | `100110` nivel 12 | **`100110`, nivel 12** |
| B | la misma línea con **`200`** | `100110` nivel 12 | **`100110`, nivel 12** |
| C | control negativo: `404` + `curl/8.18.0` | `31101` nivel 5 | **`31101`, nivel 5**, sin falso positivo |

**Costo que hay que declarar:** `100110` dispara por request. Un WPScan de 6.000 peticiones genera
6.000 alertas de nivel 12. En el laboratorio es visibilidad deseada; en producción habría que agregarla
con una compuesta o suprimir repetidos.

## 8. Qué está probado y qué no

| Afirmación | Categoría | Base |
|---|---|---|
| El `pcre2` coincide con los 42 logs reales | **observado** | prueba sobre las líneas crudas |
| `31108` es nivel 0 y `logall` está en `no` | **observado** | XML de la regla + `ossec.conf` |
| Ningún `2xx`/`3xx` puede alertar en este despliegue | **derivado** | de los dos anteriores |
| `100110` dispara con `200` y con `404` del mismo escáner | **observado** | `wazuh-logtest` sobre las reglas activas |
| El compromiso produjo 0 alertas | **declarado** | conteo sobre el log, no re-verificado |
| El denominador de 304 `404` | **declarado** | sin acceso al corpus en esta revisión |
| `100110` sigue activa hoy en el manager | **no re-verificado** | se activó el 2026-11-17; el estado actual no se comprobó en esta sesión |
| `100111` funciona con tráfico real | **pendiente** | regla con estado; `logtest` no la evalúa |

Lo que este análisis **no** prueba, y hay que decirlo: sin log de autenticación de WordPress no se sabe
qué cuenta se usó; sin FIM ni EDR no se puede confirmar persistencia; sin `error.log` de la ventana no
hay evidencia de ejecución; sin logs de red, exfiltración y movimiento lateral no son evaluables; y sin
baseline, «anómalo» se sostiene en la ausencia de tráfico de terceros, no en una comparación
estadística.

## 9. Impacto y acciones

**Severidad: Alta.** Acceso confirmado con privilegios de administrador, recorrido extenso del panel e
intento de ejecución de comandos, **sin** evidencia de persistencia, movimiento lateral ni exfiltración.
Sube a Crítica si se confirma cualquiera de las tres. No se usa CVSS: no hay CVE involucrado y no se
inventan puntajes.

| # | Tipo | Acción | Prioridad | Responsable | Estado |
|---|---|---|---|---|---|
| 1 | Evidencia | Copiar `access.log` + `error.log` y calcular SHA-256 antes de cualquier cambio | P1 | Analista | Pendiente |
| 2 | Contención | **Aislar el puerto de switch del origen** —no solo bloquear la IP: es un host interno— | P1 | Redes | Pendiente (ejercicio) |
| 3 | Contención | Invalidar **todas** las cookies y sesiones de WordPress | P1 | Dueño del activo | Pendiente (ejercicio) |
| 4 | Contención | Rotar credenciales de todas las cuentas, empezando por administradores | P1 | Dueño del activo | Pendiente (ejercicio) |
| 5 | Erradicación | Buscar `404.php` en `wp-content/themes/twentytwentyfour/` y comparar su hash con el oficial | P1 | Dueño del activo | Pendiente (ejercicio) |
| 6 | Erradicación | Revisar `uploads/`, `plugins/` y `wp-content/debug.log` | P1 | Dueño del activo | Pendiente (ejercicio) |
| 7 | Erradicación | Auditar usuarios y roles de WordPress | P1 | Dueño del activo | Pendiente (ejercicio) |
| 8 | Investigación | Analizar el host de origen: si es del segmento, es un equipo comprometido o el puesto de quien hizo la prueba | P1 | Analista | Pendiente |
| 9 | Investigación | Extender la búsqueda al corpus completo (1.883.512 líneas): este trabajo cubre el **0,35 %** | P2 | Analista | Pendiente |
| 10 | Endurecimiento | Deshabilitar `xmlrpc.php` o bloquear `system.multicall` | P2 | Dueño del activo | Pendiente (ejercicio) |
| 11 | Endurecimiento | MFA y rate limiting en `wp-login.php`; retirar el plugin de gestión de archivos; sacar `debug.log` del webroot | P2 | Dueño del activo | Pendiente (ejercicio) |
| 12 | Detección | Activar `100110` para cubrir los `2xx` de escáneres conocidos | P1 | BlueTeam | **Hecho** — activa desde 2026-11-17, **no re-verificada** |
| 13 | Detección | Medir `100111` con tráfico real y ajustar el umbral si genera ruido | P1 | BlueTeam | Pendiente |
| 14 | Datos | Habilitar `logall_json` con retención corta, para reconstruir lo que no alerta | P1 | BlueTeam | Pendiente |
| 15 | Proceso | **Ningún cierre por «sin hallazgos» sobre la cola de alertas**: pivotar siempre `200`/`206`/`302` en el log | P1 | Analista | Pendiente |

Son las 15 acciones del informe, ni una menos: **12 en P1** y 3 en P2. La única ejecutada es la 12, y
está marcada como no re-verificada en esta sesión.

Un dato pesa más que la severidad: **el origen está dentro del mismo /24**. La lectura cómoda es «un
pentester interno». La lectura incómoda es «un puesto de trabajo comprometido desde el que se pivota».
Sin inventario y sin logs del host de origen no se puede elegir, y presentar la primera como conclusión
sería cerrar el incidente antes de tiempo.

## 10. Cierre

El caso tiene **dos hallazgos y por eso dos códigos**: `TP-CONFIRMADO` para la intrusión —`302` en
`wp-login.php` → `200` de 41.924 B → 364 páginas del panel → plugin de archivos → sonda de webshell— y
`GAP-DETECCIÓN` para la ceguera de un ruleset que solo evalúa `^4`.

Y una regla que sirve más allá de este caso:

> La única conclusión que autoriza una cola de alertas vacía es sobre la **cobertura** del sistema de
> detección, nunca sobre la **ausencia de actividad**.

Ese hueco no se tapa con una regla: se tapa **guardando los eventos**. Una regla puede detectar un
escáner porque el escáner se delata en el User-Agent; no puede detectar a un usuario autenticado
navegando su propio panel, porque no hay nada anómalo en el evento individual: la anomalía está en la
secuencia. Y para ver una secuencia hay que haberla guardado.

Cerrar un caso porque el SIEM no alertó es la forma más común de no detectar un incidente durante
meses. Este se encontró leyendo el log con `grep`, a mano, 40 minutos de 1,8 millones de líneas.
