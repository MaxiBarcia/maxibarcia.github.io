---
title: "El CVE crítico que la máquina ya tenía parcheado"
description: "Ciclo completo de gestión de vulnerabilidades sobre una EC2 de producción: cinco hallazgos, ningún CVE explotable, 47 minutos de caída por un diagnóstico equivocado y la verificación que lo detectó tres días después. Qué se corrigió, qué costó y qué cambió en el proceso."
project: "Hardening de una EC2 de producción"
platform: "Ubuntu 26.04 LTS / nginx / PHP / Cloudflare"
os: "Linux (Ubuntu 26.04 LTS) · instancia EC2 de producción"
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
 - patchmanagement
 - livepatch
 - cve

hashtags:
 - "#BlueTeam"
 - "#Hardening"
 - "#VulnerabilityManagement"
 - "#PatchManagement"
 - "#AWS"

toc_label: "Contenido"
toc_sticky: true
---

**Activo: una EC2 de producción · Hallazgos: 5 · CVE explotables identificados: 0 · Coste del error: 47 minutos de servicio**

| Campo | Valor |
| --- | --- |
| Responsable | Maximiliano Barcia |
| Activo | 1 instancia EC2 de producción, Ubuntu 26.04 LTS, Cloudflare delante |
| Ventana | 2026-12-08 a 2026-12-12 · intervención del 8-dic, 13:09 a 15:24 UTC |
| Herramientas | `dpkg-query`, `apt`, `nginx -T`, Trivy, Semgrep, `pro security-status`, `curl`, consola de Cloudflare |
| Datos que protege | información de clientes |

**Qué demuestra este trabajo.** Gestión de vulnerabilidades de extremo a extremo —inventario, priorización por
explotabilidad real, remediación verificada— y la capacidad de detectar, documentar y corregir un error propio
antes de que lo encontrara un tercero. No es un ejercicio de laboratorio: es un servidor en producción, con
datos de clientes y una ventana de servicio real.

# 1. Resumen para quien decide

Se auditó una instancia de producción propia que sirve varios sitios y una aplicación interna de gestión. El
trabajo siguió el ciclo de gestión de vulnerabilidades completo: inventario, análisis de composición, análisis
estático de código, priorización por explotación real, remediación y verificación funcional.

**Resultado en una línea: cinco hallazgos, cinco identificadores de CVE, cero explotables.** Tres de los cinco
hallazgos estaban clasificados por CVE: dos no aplicaban por configuración y el tercero era un falso positivo —el
parche llevaba semanas instalado—. Los otros dos no eran vulnerabilidades, sino práctica operativa: un kernel que
llevaba cuatro meses instalado sin activarse y un certificado vencido que bloqueaba la renovación automática.

**El matiz importa:** el kernel no era un CVE, pero sí una exposición real. Ocho actualizaciones de seguridad
llevaban instaladas y nunca habían entrado en vigor, así que la máquina ejecutaba el binario de junio contra
cualquier fallo publicado después. No se puede decir «no había nada explotable»: se puede decir que no había un
CVE identificado y alcanzable por la aplicación, y que el hueco estaba en el sistema operativo.

| # | Hallazgo | CVE | Veredicto | Por qué |
| --- | --- | --- | --- | --- |
| H1 | nginx en el rango de dos RCE de 9.2 | 2 | no aplicaba | HTTP/2 desactivado en toda la configuración activa y corrección ya publicada |
| H2 | Apache con RCE de 9.8 | 1 | no aplicaba | el paquete no está instalado |
| H3 | PHP con CVE de 9.2 en el catálogo KEV | 2 | **falso positivo** | el parche estaba instalado desde antes de la intervención |
| H4 | 8 kernels de seguridad sin activar | — | remediado | 119 días ejecutando el kernel de junio |
| H5 | certificado vencido rompía `certbot` | — | remediado | la renovación automática estaba caída desde el 22-nov |

![Las siete capas de defensa y el estado de cada una tras la intervención](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/fig-01-capas.png)

Dos hechos merecen atención de dirección, porque no son técnicos:

1. **El hallazgo que parecía grave no existía.** El CVE era real y estaba en el catálogo de explotación
   conocida de CISA, pero la máquina ya tenía la corrección aplicada. El error no fue de ejecución: fue de
   fuente. Se buscó un número de versión en lugar de leer el aviso del fabricante.
2. **El único coste del caso lo produjo ese error.** Una mitigación aplicada sobre el diagnóstico equivocado
   dejó la función de subida de archivos caída **47 minutos** en un sistema en producción.

Lo que sí se corrigió es real y verificable: 55 parches pendientes llevados a cero, el kernel en vigor, la
renovación del certificado desbloqueada y una vía de subida de archivos eliminada de la aplicación.

# 2. La corrección: el hallazgo que no era

El informe original sostuvo durante tres días que el fallo de PHP era explotable y que el fabricante no había
publicado la corrección. Las dos afirmaciones eran falsas.

| Comprobación | Fuente | Resultado |
| --- | --- | --- |
| Versión que corrige el CVE en Ubuntu 26.04 | aviso USN-8948-1, publicado el **21-oct-2026** | `8.5.4-0ubuntu1.5` |
| Versión instalada **antes** de la intervención | inventario del 8-dic | **`8.5.4-0ubuntu1.6`** |
| Versión disponible en el repositorio | `apt-cache madison` | `8.5.4-0ubuntu1.6` |
| Entrada en el catálogo KEV | catálogo CISA `2026.12.11` | sí, desde el **26-oct-2026** |

`0ubuntu1.6` es una revisión posterior a `0ubuntu1.5`: la corrección de seguridad estaba aplicada. La fecha
exacta de la actualización no quedó registrada y no se reconstruye de memoria; lo observado es que ya estaba
instalada al inicio de la jornada.

## Cómo se llegó a la conclusión equivocada

El análisis partió de que el proyecto PHP había publicado las versiones `8.5.12` y `8.5.13`, comprobó que el
repositorio de la distribución no ofrecía ningún paquete con ese número y concluyó «el fabricante no publica la
corrección». Ubuntu no parchea subiendo la versión original: aplica la corrección sobre la versión que
distribuye y publica un sufijo `-0ubuntuX.Y`. La consulta correcta era el aviso de seguridad o el tracker del
fabricante, que responde en una línea: *Fixed in 8.5.4-0ubuntu1.5*.

La pertenencia a KEV era cierta y también estaba sin verificar. Ahora está consultada: los dos CVE de PHP
figuran desde el 26-oct. Los otros tres del informe —los de nginx y Apache— **no figuran**. Pertenecer a KEV
indica que se explota en el mundo real; no indica que este servidor estuviera expuesto.

## Qué invalida y qué no

**No invalida la remediación.** La subida de archivos se bloqueó en tres capas y la función se eliminó de la
aplicación por decisión de producto: eso quitó una superficie real en un servidor expuesto y quedó verificado
con prueba funcional. Una aplicación que no necesita subir archivos no debería poder hacerlo.

**Lo que cae es la justificación.** Los 47 minutos de caída no compraron el cierre de un CVE explotable, porque
no había uno. Y cae la excepción registrada: no era un riesgo aceptado, era un dato mal leído.

# 3. Los 47 minutos

![Línea de tiempo: de la premisa errónea a la reversión del cambio](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/fig-03-timeline.png)

**Causa raíz:** una búsqueda mal ejecutada devolvió cero coincidencias y ese cero se tomó como respuesta. El
dato que habilitaba el cambio era falso, y la verificación previa no lo detectó porque verificó la
configuración, no la premisa.

**Impacto:** la función de subida no estuvo disponible 47 minutos. No hubo pérdida de datos: las peticiones se
cortaban antes de llegar a PHP.

**Qué cambió en el proceso:** cuatro chequeos obligatorios antes de aplicar cualquier mitigación —la premisa
se prueba sobre el artefacto que se sirve, toda búsqueda negativa se repite con otra herramienta, cada cambio
lleva comando de reversión escrito y la verificación se hace contra el comportamiento y no contra el archivo
de configuración—. El detalle está en el registro privado del caso.

# 4. Lo que sí se corrigió

| Cambio | Antes | Después | Verificación |
| --- | --- | --- | --- |
| Parches del sistema | 55 pendientes | **0** | `apt list --upgradable` vacío |
| Kernel en ejecución | el de junio, ocho actualizaciones por detrás | **el de diciembre** | `uname -r` |
| Certificado vencido | `certbot.service` fallando | renovación simulada correcta | `renew --dry-run`, 0 unidades fallidas |
| Subida de archivos | activa en la aplicación | eliminada y bloqueada en nginx | `GET` 200, `multipart` 415 |
| Análisis estático | 4 hallazgos *blocking* | **4 de 4 falsos positivos** | lectura del código y prueba funcional |

![Subida bloqueada: regla de `multipart/form-data` en el servidor web, pool sin subidas y pruebas de respuesta 200 / 415](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/03-mitigacion.jpeg)

El hallazgo H4 es el que más enseña sobre el programa, no sobre la jornada: había **10 kernels instalados, 8
nunca activados y 2 arranques** en toda la vida de la máquina. La máquina aplicaba parches todos los días y, al
mismo tiempo, llevaba cuatro meses ejecutando un kernel de junio. `unattended-upgrades` informaba «no hay
paquetes que actualizar» y era cierto: no había nada **pendiente**; el problema era **activar** lo instalado.

![Inventario del 8-dic: versión instalada contra versión en ejecución, kernels instalados y arranques registrados](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/02-inventario.jpeg)

![Análisis estático: 46 archivos y 244 reglas ejecutadas; los cuatro hallazgos se revisaron uno a uno](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/01-sast.jpeg)

# 5. Cuatro jornadas, cuatro estados

| Jornada | Trabajo | Estado al cerrar |
| --- | --- | --- |
| 8-dic | Parcheo completo, reinicio, certificado, bloqueo y eliminación de la subida | remediado y verificado |
| 9-dic | Re-ejecución independiente de cada prueba; revisión del inventario de código | un 401 donde el informe decía 404; un cambio cancelado con evidencia |
| 10-dic | Livepatch (kernel cubierto) y cierre del puerto 80 | verificado en lo esencial |
| 12-dic | Relectura del informe contra el tracker del fabricante | H3 reclasificado a falso positivo |

La re-ejecución del 9-dic no fue una formalidad: corrigió tres afirmaciones del informe anterior. Una prueba
ejecutada por otra persona, sobre el mismo servidor, vale más que la misma prueba repetida por quien la
escribió.

# 6. Prioridad revisada: la capa del host

El trabajo anterior había diferido el endurecimiento del propio servidor con el argumento de que las capas
perimetrales eran suficientes. Ese argumento es correcto para **entrada desde internet** y no cubre nada más.

**El razonamiento.** Si toda la defensa vive en el borde, cualquier fallo del borde deja el interior sin barrera.
Una regla mal aplicada, un puerto que se abre para una prueba, un proceso que ya corre dentro del host: ninguno
de esos escenarios lo detiene un firewall perimetral. El endurecimiento del host no reemplaza al borde; es la
capa que sigue funcionando cuando el borde falla.

**Qué cambió.** El control pasó de «diferido con fecha» a «primera ventana disponible». La razón no es la
gravedad inmediata, que es baja, sino la relación entre cobertura y esfuerzo: se aplica en una ventana corta, su
reversión se mide en segundos y convierte una barrera única en dos capas independientes. El resto de los
controles del host quedó con dueño y fecha, no en la lista de «algún día».

**La lección de gestión:** un riesgo aceptado necesita dueño, fecha y un disparador de reapertura. Sin esas tres
cosas no es una aceptación: es una omisión con formato de decisión.

# 7. El borde: Cloudflare y el puerto 80

El dominio está detrás de Cloudflare en plan gratuito, con cinco de siete módulos gestionados activos. El modo
de cifrado se configuró a finales de septiembre, no estos días: el panel lo registra como *last changed · 71
days ago*.

| Modo | Qué hace | Estado |
| --- | --- | --- |
| Off | sin cifrado en el borde | descartado |
| Flexible | el cliente cifra hasta Cloudflare; el origen viaja en claro | descartado |
| Full | cifra hasta el origen, sin validar su certificado | insuficiente |
| **Full (strict)** | cifra hasta el origen y valida el certificado | **en uso** |

**Puerto 80.** Las 39 peticiones sin TLS de la ventana recibieron un 301 en el borde. En el camino se comprobó
además que nginx tiene nueve bloques `listen 80`, cada uno con redirección a HTTPS, y que el origen no responde
por el puerto 80 desde internet. Son tres mediciones distintas, no una misma petición seguida de punta a punta,
y la prueba se hizo desde una sola red: no se afirma un cierre global.

**Tráfico.** En 30 días el dominio recibió 18,19 mil peticiones; **15,86 mil (87,2 %) no se sirvieron desde la
instancia**. Ese dato es una medición. Cuántas de esas peticiones eran hostiles no lo es: el panel agrupa
bloqueos y desafíos superados por usuarios legítimos en el mismo número. Un origen único con 2,83 mil
peticiones admite varias explicaciones —raspador, monitor de disponibilidad, CDN intermedio, salida NAT
compartida— y queda como indicio, no como hallazgo.

![Panel de tráfico del dominio en la vista de 24 h. Las cifras de 30 días del párrafo anterior salen de la misma consola, en la ventana ampliada](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/04-cloudflare-overview.png)

# 8. Livepatch: el control preventivo

El kernel era el hueco estructural. Aplicar el parche no cambia el binario en memoria hasta el reinicio, y sin
un disparador que obligue a reiniciar el ciclo se repite: un día después de la intervención, la máquina ya
volvía a pedir reinicio por dos paquetes de espacio de usuario.

Se habilitó Livepatch con la suscripción gratuita, sin activar servicios por arrastre y con el procedimiento de
reversión escrito antes de empezar. Resultado: **serie de kernel cubierta, suscripción en línea, cero parches
pendientes.**

**Lo que este control demuestra y lo que no.** Demuestra que el próximo parche de kernel se aplicará sin
reiniciar. No demuestra que se haya aplicado uno: no había ninguno disponible cuando se habilitó. Es un control
**preventivo**, no una reparación, y presentarlo como lo segundo sería el mismo error que este informe corrige.

# 9. Riesgo residual

| Categoría de riesgo | Estado | Responsable | Revisión |
| --- | --- | --- | --- |
| Endurecimiento del host | en curso, primera ventana | responsable | esta semana |
| Dependencia de una sola capa perimetral | identificada, con segunda capa en preparación | responsable | 15-ene-2027 |
| Acceso administrativo | revisado, con controles pendientes | responsable | 15-ene-2027 |
| Gestión de identidades en el proveedor | pendiente | responsable | 15-ene-2027 |
| Activación de parches de espacio de usuario | recurrente, sin disparador automático | responsable | decisión pendiente |
| Detección de endpoints | fuera de alcance | responsable | bloqueado por recursos |

Quedan **diez excepciones registradas**, todas con dueño y fecha de revisión. La undécima se cerró al verificar
el parche de PHP: no era una excepción, era un dato mal leído.

**Ningún riesgo está aceptado sin dueño y fecha.** Una excepción sin fecha de revisión no es una decisión: es
un olvido con formato de decisión.

# 10. Indicadores

| Indicador | Valor | Lectura |
| --- | --- | --- |
| Parches pendientes | 55 → 0 | cerrado con reinicio efectivo |
| Exposición del kernel | **119 días** | instalado en agosto, activado en diciembre |
| Hallazgos con acción remediados en plazo | **0 de 2** | el programa no tenía disparador de reinicio |
| Falsos positivos del análisis estático | 4 de 4 | el escáner no distingue contexto |
| Coste del error de diagnóstico | 47 minutos | función caída, sin pérdida de datos |
| CVE explotables identificados | **0 de 5** | tres hallazgos los concentraban; dos no aplicaban y uno ya estaba parcheado |

**Conclusión de gestión.** El valor del ejercicio no está en los cinco hallazgos, sino en dos cosas que una
auditoría de casillas no produce: se encontró un hueco estructural que ninguna alerta mostraba —cuatro meses de
kernel sin activar— y se detectó un error propio antes de que lo detectara un tercero. Lo segundo es el
resultado más importante del caso: **un informe sin segunda lectura es un borrador con formato.**

# Anexo: verificación

```bash
# inventario: instalado contra en ejecución
uname -r; uptime -s; lsb_release -ds
dpkg-query -W -f='${Package} ${Version}\n' nginx php8.5-fpm openssl libc6 systemd
apt list --upgradable | grep -c upgradable

# un CVE se verifica en el tracker del fabricante, no en el índice de versiones
curl -s https://ubuntu.com/security/CVE-2026-109618 \
  | sed 's/<[^>]*>/ /g' | tr '\n' ' ' | tr -s ' ' | grep -o 'resolute Fixed in [^ ]*'
# resolute Fixed in 8.5.4-0ubuntu1.5

# el control de subida, sobre lo que se sirve
curl -sk -o /dev/null -w '%{http_code}\n' -H 'Host: ejemplo.com' https://127.0.0.1/app/
curl -sk -o /dev/null -w '%{http_code}\n' -H 'Host: ejemplo.com' \
  -F 'file=@/etc/hostname' 'https://127.0.0.1/app/index.php?action=upload'   # 415

# estado del sistema
systemctl --failed --no-pager --no-legend
```

**Límites de esta publicación.** El bloqueo de subida actúa sobre el encabezado
`Content-Type: multipart/form-data` literal; no se probaron variantes de codificación —mayúsculas mixtas,
parámetros añadidos, encabezado duplicado— ni otros puntos de entrada de PHP. Se afirma «vía conocida
bloqueada», no «vector cerrado». El dominio, la instancia y la red se describen en abstracto. Las seis imágenes
son de dos tipos: dos figuras propias —el mapa de capas y la línea de tiempo— y cuatro capturas de consola. En
las capturas, dominio, cuenta, rutas, versiones y nombres de release están tapados con barras negras.
