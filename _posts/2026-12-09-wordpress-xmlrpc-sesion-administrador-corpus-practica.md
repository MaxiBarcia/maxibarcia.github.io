---
title: "WordPress comprometido en 40 minutos por XML-RPC: el SIEM no vio nada"
description: "Análisis forense de un corpus de práctica: 4.799 peticiones a xmlrpc.php, una sesión de administrador abierta, 364 páginas del panel recorridas y una sonda de webshell. El ruleset web de Wazuh solo mira respuestas 4xx, así que el compromiso completo produjo cero alertas. Incluye la medición de por qué, y las reglas que faltaban."
project: "SOC — análisis de corpus de práctica"
platform: "WordPress 6.9.4 / Apache 2.4.58 / Wazuh 4.14.3"
os: "Linux (Ubuntu)"
categories: [soc, wazuh, blueteam]
tags:
 - wordpress
 - xmlrpc
 - wazuh
 - siem
 - dfir
 - threatHunting
 - mitreattack
 - bruteforce
 - webshell
 - blueTeam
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
---

**Ventana: 40 min 34 s · Peticiones: 6.644 · Alertas del SIEM: 42 · Alertas del compromiso: 0 · Veredicto: `TP-CONFIRMADO` + `GAP-DETECCIÓN`**

> **Sobre el corpus.** El análisis se hace sobre un **corpus de práctica**: la captura de un pentest,
> reproducida en un laboratorio propio, no tráfico en vivo ni un activo del que sea responsable.
> Los identificadores del caso —direcciones, nombre del host y rutas del corpus— están **normalizados**
> para esta publicación (se usan rangos reservados para documentación). Los valores originales quedan
> en el informe interno. Las acciones del final son un **ejercicio**, no órdenes ejecutadas.

---

## 1. Resumen

El 13 de marzo de 2026, entre las 15:04 y las 15:44 (UTC−9), un host **del mismo segmento** que el
servidor atacó una instalación de WordPress. Primero la reconoció de forma automatizada y consiguió
que le sirviera un archivo de depuración; después lanzó **4.799 peticiones a la interfaz XML-RPC**,
que es el mecanismo de fuerza bruta por lotes de WordPress. A las 15:17 **quedó con una sesión
autenticada**, que usó para recorrer **364 páginas del panel de administración**, abrir el plugin de
gestión de archivos y **probar una webshell**. La sesión seguía activa en la última línea de la
ventana analizada.

El sistema de detección **no emitió ninguna alerta sobre el acceso**. Su regla web solo reacciona a
respuestas de error (`4xx`). Las 42 alertas del SIEM describen el reconocimiento fallido, no el
compromiso. El caso se detectó **por revisión manual del log**, no por la cola de alertas.

Ese es el hallazgo que este trabajo intenta explicar: no "un WordPress fue comprometido", sino
**por qué un ruleset que funcionaba correctamente era estructuralmente incapaz de verlo**.

---

## 2. El activo y la ventana

| Campo | Valor | Categoría |
|---|---|---|
| Host | `wp-lab.test` — `203.0.113.10` — puerto 8080 | observado |
| Rol | Servidor web de aplicación (WordPress) | observado |
| Apache | **2.4.58 (Ubuntu)** | observado (indirecto: banner en el User-Agent de las conexiones internas de Apache) |
| WordPress | **6.9.4** | observado (indirecto: `?ver=6.9.4` en los recursos) |
| Plugin | `wp-file-manage` | observado (slug literal de la URL) |
| Origen | `203.0.113.23` | observado |
| Relación de red | **mismo /24 que el servidor** (`203.0.113.0/24`) | estimado (sin máscara en la fuente) |
| Ventana | 15:04:02 → 15:44:36 (UTC−9) = **40 min 34 s** | observado |
| Recorte | **6.644 líneas** (primera y última verificadas) | observado |
| Corpus original | 1.883.512 líneas / 285.330.194 bytes / 13→17 mar | observado |
| Cobertura | **0,35 %** de las líneas | derivado |
| Baseline del activo | no disponible | pendiente |

Dos datos que no vienen de un supuesto:

- **La versión de Apache** sale de una línea del propio log: `"OPTIONS * HTTP/1.0" 200 126 "-"
  "Apache/2.4.58 (Ubuntu) (internal dummy connection)"`, con 6 ocurrencias. Es el servidor
  identificándose a sí mismo.
- **La duración real** no es "una hora": son 40 min 34 s, y son la primera y la última línea del
  archivo. De ese número dependen todos los denominadores de §3.

---

## 3. Cuánto del corpus se analizó (y por qué importa decirlo)

Dos métricas distintas, cada una con su nombre:

| Métrica | Cálculo | Resultado | Qué significa |
|---|---|---|---|
| **Cobertura de eventos 4xx** | 39 alertas reales / 304 respuestas `404` | **12,8 %** | de los eventos que la regla *podía* ver, detectó 39 |
| **Ratio alerta / petición** | 42 alertas / 6.638 peticiones | **0,63 %** | cuántas alertas genera el ruleset por petición |

El 0,63 % **no es cobertura**: es cuánto ruido produce el ruleset. Confundir las dos cosas es cómo
se llega a la frase "el SIEM detecta el 0,63 % de los ataques", que no significa nada.

Ningún denominador queda sin origen:

- **6.638** = 6.644 líneas − **6** `OPTIONS *` de `127.0.0.1` (conexiones internas de Apache).
- **42** = 41 × `31101` + 3 × `31151` − 2 artefactos. Pero la señal única son **39 eventos**: las 3 de
  `31151` son **compuestas**, derivadas de los mismos `4xx` ya contados. Contarlas como "eventos
  detectados" sería doble conteo.
- **304** = 288 `404` por `HEAD` + 16 por `GET`.

**Por qué la cobertura fue del 12,8 % y no del 100 %:** el colector descartó eventos durante la carga
masiva con `message queue is full (1024)`. La consecuencia metodológica es la que ordena todo el
resto del trabajo: **ninguna conclusión se apoya en la cola de alertas; todas se verifican contra el
log crudo**.

---

## 4. La línea de tiempo

| # | Hora (UTC−9) | Hito | Qué se observó |
|---|---|---|---|
| 1 | 15:04:02 | preparación | `GET /wordpress` con `curl` → 301 + **8 POST a `xmlrpc.php`** → 200 |
| 2 | 15:07:59 | reconocimiento | WPScan: `wp-login.php` → 404 |
| 3 | 15:08:20 | **hallazgo** | **`debug.log` → `206`, 651 bytes servidos** (el archivo existe) |
| 4 | 15:08:20 | reconocimiento | `wp-signup.php` → 302 y `wp-login.php?action=register` → 302 |
| 5 | 15:08:29 | reconocimiento | `wp-config-sample.php` → 500 |
| 6 | **15:08–15:09** | **intento** | **4.773 POST a `xmlrpc.php` (WPScan): 1.883 + 2.890 en dos minutos** |
| 7 | 15:11–15:12 | intento | 2 POST a `xmlrpc.php` con Firefox, en paralelo al escaneo |
| 8 | **15:17:22** | **acceso** | **`POST wp-login.php` → `302` con 1.416 bytes: sesión iniciada** |
| 9 | 15:17:27 | **discovery** | `GET wp-admin/` → **`200` con 41.924 bytes** |
| 10 | 15:17–15:29 | **discovery** | **364 páginas del panel con `200`**, 6 × `wp/v2/users/me`, 8 × `mk_file_folder_manager` |
| 11 | 15:24:07 | **intento** | **`404.php?cmd=id` → `404`** (sonda de webshell, `curl`) |
| 12 | 15:24:50 | **intento** | **`404.php?cmd=id` → `404`** (segundo intento idéntico) |
| 13 | 15:29:33 | **discovery** | `admin.php?page=wp_file_manager` → `200` con 33.114 bytes |
| 14 | 15:44:36 | — | fin de la ventana, con la sesión todavía activa |

Los dos `302` que importan: el de `wp-signup.php` (WPScan sondeando el auto-registro) y el de
`wp-login.php` con 1.416 bytes, que es **el inicio de sesión exitoso**. Un `302` en `wp-login.php`
después de 4.799 intentos de fuerza bruta no es una redirección cualquiera: es el momento en que el
atacante deja de adivinar.

Las líneas crudas, tal como aparecen en el log (con los identificadores normalizados):

```
203.0.113.23 - - [13/Mar/2026:15:08:20 -0900] "GET /wordpress/wp-content/debug.log HTTP/1.1" 206 651 ... "WPScan v3.8.28"
203.0.113.23 - - [13/Mar/2026:15:17:22 -0900] "POST /wordpress/wp-login.php HTTP/1.1" 302 1416 ... "Firefox/140.0"
203.0.113.23 - - [13/Mar/2026:15:17:27 -0900] "GET /wordpress/wp-admin/?admin_email_remind_later=1 HTTP/1.1" 200 41924 ...
203.0.113.23 - - [13/Mar/2026:15:24:50 -0900] "GET /wordpress/wp-content/themes/twentytwentyfour/404.php?cmd=id HTTP/1.1" 404 437 ... "curl/8.18.0"
203.0.113.23 - - [13/Mar/2026:15:29:33 -0900] "GET /wordpress/wp-admin/admin.php?page=wp_file_manager HTTP/1.1" 200 33114 ...
```

---

## 5. Las 6.644 líneas, cerradas

Un informe que no cierra sus totales no se puede auditar. Estos cierran por filas y por columnas:

**Por método y User-Agent:**

| Origen | POST | GET | HEAD | OPTIONS | Total |
|---|---|---|---|---|---|
| WPScan | 4.773 | 591 | 854 | 0 | **6.218** |
| Firefox 140 | 34 | 342 | 6 | 10 | **392** |
| curl | 24 | 4 | 0 | 0 | **28** |
| Apache (dummy) | 0 | 0 | 0 | 6 | **6** |
| **Total** | **4.831** | **937** | **860** | **16** | **6.644** |

**Los 4.831 POST, por URL y User-Agent** — la tabla que revela el patrón real:

| URL | WPScan | Firefox | curl | Total |
|---|---|---|---|---|
| `/wordpress/xmlrpc.php` | 4.773 | 2 | **24** | **4.799** |
| `/wordpress/wp-admin/admin-ajax.php` | 0 | 23 | 0 | 23 |
| `/wordpress/index.php/wp-json/wp/v2/users/me` | 0 | 6 | 0 | 6 |
| `/wordpress/index.php/wp-json/.../404` | 0 | 2 | 0 | 2 |
| `/wordpress/wp-login.php` | 0 | 1 | 0 | 1 |
| **Total** | **4.773** | **34** | **24** | **4.831** |

La fuerza bruta no la hizo una herramienta, sino **tres**: WPScan, `curl` y el navegador. Atribuir
las 4.799 a WPScan es el tipo de error que se comete cuando se mira el User-Agent dominante y no se
cruza con la URL.

**El panel de administración, desglosado** (759 peticiones a `wp-admin/`):

| User-Agent | 200 | 302 | 404 | Total |
|---|---|---|---|---|
| Firefox (operación) | **364** | 1 | 0 | **365** |
| WPScan (enumeración) | 346 | 0 | 48 | 394 |

Las 346 de WPScan con `200` son `load-styles.php` y similares: recursos que existen y responden. Las
48 con `404` son sondas de CSS/JS de versiones viejas. **La actividad posterior al login son las 364
páginas con `200` del navegador**, más las 23 POST a `admin-ajax.php`. Un `200` repetido 364 veces
no es ruido: es alguien recorriendo un panel.

---

## 6. La cadena en once fases

| Fase | Estado | Evidencia |
|---|---|---|
| Reconnaissance | **observado** | 6.218 peticiones WPScan; `debug.log` servido |
| Resource Development | no observado | sin evidencia |
| Initial Access | **observado** | `302` en `wp-login.php` (T1078) |
| **Credential Access** | **estimado** (media) | 4.799 POST a `xmlrpc.php` (T1110.001) |
| Execution | **intento** | `404.php?cmd=id` → `404` ×2 (T1505.003 intento) |
| Persistence | **no observado** | sin FIM ni acceso al servidor |
| Privilege Escalation | **no observado** | ya tenía rol de administrador de la aplicación |
| Defense Evasion | **estimado** (baja) | cambio de User-Agent (WPScan → Firefox) para mezclarse con tráfico de navegador |
| Discovery | **observado** (resultado) | 364 páginas del panel + 8 × `mk_file_folder_manager` |
| Collection | **estimado** (baja) | el plugin de archivos permite lectura; no se ve qué leyó |
| Lateral Movement / Exfiltration | **no observado** | sin logs de red ni de salida |

Escribir "no observado" en cuatro fases no es una debilidad del análisis: es lo que separa un
informe de una película. La ausencia de evidencia de persistencia no significa que no la haya;
significa que **este corpus no puede responder esa pregunta**, y eso hay que decirlo.

| Táctica | Técnica | ID | Evidencia | Categoría |
|---|---|---|---|---|
| Reconnaissance | Active Scanning: Vulnerability Scanning | **T1595.002** | 6.218 peticiones con UA `WPScan v3.8.28` | observado |
| Credential Access | Brute Force: Password Guessing | **T1110.001** | 4.799 POST a `xmlrpc.php` previos al éxito | estimado (media) |
| Initial Access | Valid Accounts | **T1078** | `302` en `wp-login.php` + panel de 41.924 B | observado |
| Discovery | File and Directory Discovery | **T1083** | 364 páginas de `wp-admin`, 8 × File Manager | observado (resultado) |
| Execution / Persistence | Server Software Component: Web Shell | **T1505.003** | `404.php?cmd=id` → **404 ×2**: **intento, no éxito** | observado (intento) |

`T1505.003` se mapea como **intento**, no como técnica consumada: la sonda devolvió `404` porque el
archivo no existía. La capacidad de escribir archivos **sí existía** (plugin File Manager), pero no
hay evidencia de que se usara para dejar un webshell.

---

## 7. Por qué el SIEM no vio nada

Esta es la regla real, copiada del manager (Wazuh 4.14.3), del ruleset `0245-web_rules.xml`, dentro
del grupo `web,accesslog`:

```xml
<rule id="31101" level="5">
  <if_sid>31100</if_sid>
  <id>^4</id>
  <description>Web server 400 error code.</description>
  <group>attack,pci_dss_6.5,...</group>
</rule>

<rule id="31151" level="10" frequency="14" timeframe="90">
  <if_matched_sid>31101</if_matched_sid>
  <same_source_ip />
  <description>Multiple web server 400 error codes from same source ip.</description>
  <mitre>
    <id>T1595.002</id>
  </mitre>
  <group>web_scan,recon,pci_dss_6.5,...</group>
</rule>
```

| Campo | 31101 | 31151 |
|---|---|---|
| Nivel | 5 | 10 |
| Condición | `if_sid 31100` + `<id>^4</id>` → cualquier **4xx** | `frequency=14`, `timeframe=90`, `same_source_ip` |
| Grupos propios | `attack` + compliance | `web_scan`, `recon` + compliance |
| Bloque `<mitre>` | **no tiene** | `T1595.002` |
| Alertas | 41 (39 reales + 2 artefactos) | 3 |

**Qué detectó:** 14 respuestas `4xx` del mismo origen en 90 segundos → escaneo automatizado. **Lo hizo
bien.** Esa regla describió exactamente lo que vio.

**Qué no podía detectar: el resultado.** La regla atómica solo reacciona a `^4`, es decir a **fallos**.
Todo lo que el atacante **logró** —`200`, `206`, `302`— quedó fuera de su alcance por diseño. Resultado:
**cero alertas para el evento principal de un incidente confirmado**.

> Un ruleset que solo mira errores mide la torpeza del atacante, no su éxito. Y un atacante
> competente es, por definición, el que deja de producir errores.

La escalada tampoco era gratuita: `31151` necesita 14 respuestas `4xx` del mismo origen en 90 s. El
volumen de fuerza bruta (4.799 peticiones) produjo **3 alertas**, no 3.000. La aritmética de la
escalada da `42 = 3 × 14`: tres ventanas completas de 90 segundos, y el resto del tiempo el atacante
estuvo produciendo `200`.

---

## 8. La medición: cuánto tapaba realmente el agujero

Una cosa es decir "falta cobertura" y otra es medirlo. El anexo de cobertura del trabajo original
re-ejecuta **43 comprobaciones** sobre las 44 alertas reales y sobre `wazuh-logtest` con las reglas
activas. Todas pasan, y el resultado es más incómodo que el diagnóstico:

| Afirmación | Categoría |
|---|---|
| Ningún `2xx`/`3xx` puede alertar en este despliegue (`31108` es nivel 0 + `logall: no`) | **derivado** de dos hechos observados |
| Una regla candidata cubre los `200` de **escáneres identificados por User-Agent** | **observado** (`wazuh-logtest`) |
| La misma regla habría marcado los 346 `200` de `wp-admin` del escáner | **inferido** |
| Un `200` de un **navegador autenticado** sigue siendo invisible | **derivado**, y es el caso de las 364 páginas |

La conclusión:

> **El hueco de fondo no se tapa con una regla. Se tapa guardando los eventos.**

Una regla puede detectar un escáner porque el escáner se delata en el User-Agent. No puede detectar
a un usuario autenticado navegando su propio panel, porque **no hay nada anómalo en el evento
individual**: la anomalía está en la secuencia. Y para ver una secuencia hay que haberla guardado.

Eso convierte a `logall` / `logall_json` en un control de seguridad, no en una preferencia de
almacenamiento. Es la clase de decisión que se toma una vez y decide qué incidentes se podrán
investigar durante los dos años siguientes.

---

## 9. Las reglas que faltaban

Causa raíz: el ruleset web evalúa `^4`. El acceso exitoso, la fuerza bruta, la sonda de webshell y la
lectura de archivos sensibles no tenían regla.

| # | Regla | Detecta | Nivel | MITRE | Prioridad |
|---|---|---|---|---|---|
| 1 | `100200` + `100201` | >100 POST/min a `xmlrpc.php` del mismo origen | 3 + 10 | T1110.001 | P1 |
| 2 | `100210` | `302` en `wp-login.php` = login exitoso | 10 | T1078 | P1 |
| 3 | `100220` | `action=mk_file_folder_manager` | 12 | T1083 | P1 |
| 4 | `100221` | `action=upload-plugin` | 12 | T1105 | P1 |
| 5 | `100230` | consulta a `wp/v2/users` | 7 | T1087 | P3 |
| 6 | `100240` | `200`/`206` sobre `debug.log`, `wp-config.php`, `.env`, `.git` | 10 | T1083 (aproximado) | P1 |
| 7 | `100250` | **parámetro de ejecución de comandos en la URL** (`?cmd=`, `?exec=`) | 12 | T1505.003 (intento) | P1 |

Dos notas sobre los mapeos, porque un ID de MITRE inventado arruina la credibilidad de todo el resto:

- `100220` y `100240` usan `T1083` porque describen **descubrir o leer archivos**, no persistencia.
- `100240` lleva una nota explícita: **ninguna técnica de ATT&CK describe "el servidor sirve su propio
  log"**. El mapeo es una aproximación declarada, no una equivalencia.
- `100221` usa `T1105` (transferencia de herramientas hacia el activo) y no `T1505.003`: la
  persistencia solo se confirma con FIM.

Las reglas **no se activaron**. Requieren `wazuh-logtest` antes de entrar en producción, y en el
laboratorio el `logtest` no evalúa reglas con estado (`100111`). Una regla que no se probó no es una
regla: es una hipótesis con sintaxis XML.

---

## 10. Lo que este análisis no prueba

| Límite | Consecuencia |
|---|---|
| Se analizó el **0,35 %** del corpus (40 min de 40 días) | hay 4 días de tráfico sin revisar |
| Sin **log de autenticación** de WordPress | la cuenta comprometida no se puede determinar |
| Sin **FIM** del servidor | no se puede afirmar ni negar persistencia |
| Sin **cuerpo de los POST** | no se sabe qué credenciales se probaron ni cuáles funcionaron |
| Sin **logs del host de origen** | la hipótesis más grave queda abierta: si `203.0.113.23` es un equipo del segmento **ya comprometido**, el origen no es "el atacante" sino una víctima intermedia |
| Corpus **reproducido**, no tráfico en vivo | no hay baseline del activo con el que comparar |

Esa última hipótesis merece un párrafo. El origen está **dentro del mismo /24** que el servidor. La
lectura cómoda es "un pentester interno". La lectura incómoda es "un puesto de trabajo comprometido
desde el que se pivota". Sin inventario y sin logs del host de origen, **no se puede elegir**, y
presentar la primera como conclusión sería exactamente el tipo de sesgo que hace que un incidente se
cierre antes de tiempo.

---

## 11. Qué corregí de mi propia versión

Este trabajo pasó por tres versiones. La revisión independiente rechazó las dos primeras con 15 y 15
objeciones. Las que cambiaron conclusiones, no solo redacción:

| Error | Corrección |
|---|---|
| Atribuí `web_scan`, `recon` y `T1595.002` **a la regla 31101** | son de la **31151**; la 31101 solo tiene `attack` y no tiene bloque MITRE. Los grupos `web,accesslog` son del archivo, no de la regla |
| Decía "una hora" de análisis | 40 min 34 s, con primera y última línea verificadas |
| "Origen externo" | está **en el mismo /24**: se agregó la hipótesis H5 (host del segmento comprometido) y la contención por switch |
| Presentaba `4.830 POST + 1` con un sumando huérfano | 4.831 = 4.830 con `200` + 1 con `302` |
| Llamaba "cobertura" al 0,63 % | el 0,63 % es **ratio alerta/petición**; la cobertura es 12,8 % |
| Atribuía las 4.799 a WPScan | fueron **tres herramientas**: 4.773 WPScan + 24 curl + 2 Firefox |
| La cadena no tenía fase de Credential Access | 11 fases con `T1110.001` donde corresponde |
| Un anexo declaraba omitida la infraestructura **mientras otra sección la publicaba** | verificado sección por sección |

Las dos primeras rondas se rechazaron también por algo que no era técnico: **el informe se
auto-asignaba el veredicto de la revisión antes de que existiera**. Un autor no firma su propia
auditoría. Separar "lo que corregí" de "lo que un revisor independiente aprobó" no es burocracia: es
la única forma de que el documento signifique algo.

---

## 12. Cierre

El caso tiene **dos códigos porque tiene dos hallazgos**:

- **`TP-CONFIRMADO`** para la intrusión: `302` en `wp-login.php` → `200` de 41.924 B → 364 páginas del
  panel → plugin de archivos → sonda de webshell.
- **`GAP-DETECCIÓN`** para la ceguera: un ruleset que solo evalúa `^4` no puede alertar sobre un
  compromiso exitoso.

Y una regla que sirve más allá de este caso:

> La única conclusión que autoriza una cola de alertas vacía es sobre la **cobertura** del sistema de
> detección, nunca sobre la **ausencia de actividad**.

Cerrar un caso porque el SIEM no alertó es la forma más común de no detectar un incidente durante
meses. El caso se encontró leyendo el log con `grep`, a mano, 40 minutos de 1,8 millones de líneas.

---

*Este análisis se hizo sobre un corpus de práctica. No describe un incidente en un activo propio ni
de un tercero identificable: los identificadores están normalizados y las acciones propuestas son un
ejercicio de tabletop, no una respuesta ejecutada.*
