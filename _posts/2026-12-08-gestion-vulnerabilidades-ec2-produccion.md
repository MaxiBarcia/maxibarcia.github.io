---
title: "Gestión de vulnerabilidades en una instancia de producción"
description: "Informe de intervención sobre una instancia de producción: cinco hallazgos, ningún CVE explotable, 55 parches aplicados y 47 minutos de servicio perdidos por un diagnóstico equivocado. Método, riesgo, remediación y controles."
project: "Gestión de vulnerabilidades en producción"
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

image:
  path: /assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/banner.png
  alt: "Report cover: vulnerability management on a production instance"

toc_label: "Contenido"
toc_sticky: true
---

| Campo | Valor |
| --- | --- |
| Documento | Informe de intervención · gestión de vulnerabilidades |
| Responsable | Maximiliano Barcia |
| Activo | Una instancia de producción con datos de clientes, Ubuntu 26.04 LTS, con CDN y WAF delante |
| Periodo | 8 al 12 de diciembre de 2026 · intervención del 8, de 13:09 a 15:24 UTC |
| Alcance | Sistema operativo, servicios web, aplicación y borde |
| Clasificación | Público, sin identificadores de infraestructura |

## 1. Resumen ejecutivo

Se auditó y corrigió una instancia de producción propia que sirve varios sitios y una aplicación de gestión. El trabajo cubrió el ciclo completo: inventario de lo que realmente corre, análisis de composición, análisis estático del código, priorización por explotabilidad, remediación y verificación funcional. Cada cambio se aplicó sobre un servicio en uso y llevaba escrita su reversión antes de ejecutarse.

**Resultado: cinco hallazgos, cinco identificadores de CVE, ninguno explotable.** Tres estaban clasificados por CVE y se cerraron por configuración o por evidencia: dos no aplicaban al entorno y el tercero era un falso positivo, porque el parche llevaba semanas instalado. Los otros dos no eran vulnerabilidades, sino práctica operativa: un kernel que llevaba cuatro meses instalado sin activarse y un certificado vencido que bloqueaba la renovación automática.

| Indicador | Antes | Después |
| --- | --- | --- |
| Parches pendientes | 55 | 0 |
| Kernel en ejecución | El de junio, con 119 días de exposición | El de diciembre |
| Renovación del certificado | caída desde el 22 de noviembre | simulada y correcta |
| Superficie de carga de archivos | activa en la aplicación | eliminada y bloqueada |
| Hallazgos abiertos con acción | 2 | 0 |

El dato que más importa a dirección no es técnico: **el hallazgo que parecía grave no existía**, y el único coste del caso lo produjo el error de diagnóstico que lo sostuvo. El CVE era real y estaba en el catálogo de explotación conocida, pero la corrección estaba aplicada desde antes de la intervención. Durante tres días el informe afirmó lo contrario porque se buscó un número de versión en lugar de leer el aviso del fabricante.

La consecuencia fue una mitigación aplicada sobre una premisa falsa que dejó fuera de servicio la carga de archivos durante 47 minutos. No hubo pérdida de datos y el servicio se restableció el mismo día. La lección quedó convertida en cuatro controles obligatorios antes de cualquier cambio, descritos en la sección 7.

## 2. Alcance y objetivos

**Objetivo.** Reducir la exposición real de una instancia de producción sin interrumpir el servicio, y dejar el estado documentado y verificable.

**Alcance.** Sistema operativo y paquetes, servicios web, aplicación y borde. Quedaron fuera, por decisión y no por omisión, la segmentación de red y la automatización de respuesta: en una instancia única no aportan y consumen la ventana disponible.

**Criterio de priorización.** No se ordenó por CVSS. Un 9.8 en un paquete que no está instalado no es un riesgo; un 5 en un componente expuesto sí. Cada hallazgo pasó por tres preguntas: si el componente es alcanzable desde internet, si la configuración activa permite el ataque y si la corrección del fabricante está publicada y aplicada. Cuando la segunda respuesta era negativa, el hallazgo se cerraba con evidencia.

**Criterio de evidencia.** Cada afirmación del informe distingue lo observado —con el comando y su salida—, lo declarado por una persona y lo estimado. Un hallazgo no se cierra con una impresión.

## 3. Marco de referencia

El trabajo se alinea con las prácticas habituales de gestión de vulnerabilidades y de cambio, sin certificar cumplimiento de ninguna norma.

| Requisito | Referencia | Cómo se atiende |
| --- | --- | --- |
| Inventario de software y configuración | ISO/IEC 27001:2022, A.8.9; CIS Controls v8, control 4 | Inventario de lo instalado contra lo que se ejecuta |
| Gestión de vulnerabilidades técnicas | ISO/IEC 27001:2022, A.8.8; CIS Controls v8, control 7 | Identificación, priorización, remediación y verificación |
| Planificación del parcheo | NIST SP 800-40 Rev. 4 | Ventana, reversión escrita y verificación posterior |
| Gestión del cambio | ISO/IEC 27001:2022, A.8.32 | Cambio con premisa probada, reversión y prueba funcional |
| Excepciones y riesgo aceptado | A.8.8 y registro propio | Dueño, motivo y fecha de revisión por excepción |

## 4. Hallazgos

| ID  | Hallazgo                                                | Severidad | CVE | Decisión                                                      | Evidencia                                 |
| --- | ------------------------------------------------------- | --------- | --- | ------------------------------------------------------------- | ----------------------------------------- |
| H1  | Servidor web en el rango de dos RCE de 9.2              | Crítica   | 2   | No aplica: HTTP/2 desactivado en toda la configuración activa | Configuración cargada                     |
| H2  | Servidor Apache con RCE de 9.8                          | Crítica   | 1   | No aplica: el paquete no está instalado                       | Inventario de paquetes                    |
| H3  | Intérprete PHP con CVE de 9.2 en catálogo KEV           | Crítica   | 2   | Falso positivo: parche instalado antes de la intervención     | Aviso del fabricante e inventario inicial |
| H4  | Ocho actualizaciones de kernel instaladas sin activar   | Alta      | —   | Remediado con reinicio y verificación                         | Historial de kernels y arranques          |
| H5  | Certificado vencido bloqueando la renovación automática | Media     | —   | Remediado y verificado en simulación                          | Estado del servicio de renovación         |
|     |                                                         |           |     |                                                               |                                           |

El inventario del 8 de diciembre, hecho antes de tocar nada, es la prueba base de H1, H2 y H4: qué versión estaba instalada, cuál estaba en ejecución y cuántos kernels esperaban activación.

![Inventario del 8 de diciembre: versión instalada contra versión en ejecución, kernels instalados y arranques](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/02-inventario.jpeg)

## 5. Análisis de riesgo

La evaluación es cualitativa: probabilidad por impacto sobre cinco niveles, aplicada por el responsable con la evidencia delante y revisada tras la remediación. No sustituye una puntuación CVSS ni pretende ser un cálculo.

![Matriz de riesgo: evaluación inicial y situación tras la intervención](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/fig-04-matriz-riesgo.png)

Antes de la intervención, el riesgo concentrado era el del intérprete (H3): alta probabilidad percibida por su presencia en el catálogo de explotación conocida, impacto alto por tratarse del componente que procesa las peticiones. La evaluación posterior muestra que esa probabilidad era nula en la práctica: el parche estaba aplicado y la versión instalada era posterior a la que corrige.

El segundo riesgo real no era un CVE. El kernel llevaba 119 días ejecutando un binario anterior a ocho actualizaciones de seguridad ya instaladas: probabilidad baja, impacto alto, y ningún escáner lo mostraba porque no es una vulnerabilidad identificada, sino un estado del sistema.

## 6. Remediación ejecutada

| Cambio | Situación inicial | Situación final | Verificación |
| --- | --- | --- | --- |
| Parcheo del sistema | 55 paquetes pendientes | 0 pendientes | Consulta de actualizables vacía |
| Kernel | Ejecutando el binario de junio | Binario de diciembre en memoria | Versión en ejecución |
| Certificado | Renovación automática caída desde el 22 de noviembre | Renovación simulada correcta | Simulación sin errores y cero unidades fallidas |
| Carga de archivos | Activa en la aplicación | Eliminada del código y bloqueada en el servidor web | Prueba funcional: servicio 200, carga 415, router 200 |
| Límites del intérprete | Techo del analizador de formularios holgado | Cuatro topes por pool: variables, número de archivos, tamaño de cuerpo y memoria | Configuración cargada y servicio en 200 |
| Análisis estático | Cuatro hallazgos bloqueantes | Cuatro falsos positivos documentados | Lectura del código y prueba funcional |

El reinicio se trató como un cambio en sí mismo: ventana elegida, aviso previo, comprobación de que no hubiera trabajo en curso y verificación servicio por servicio antes de devolver la máquina a uso.

![Verificación posterior al cambio: fecha, kernel en memoria, cero paquetes actualizables y ninguna unidad fallida](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/11-validacion-sistema.png)

El inventario del mismo día muestra el salto completo: ocho actualizaciones de kernel instaladas, dos arranques registrados y 119 días con el binario de junio en memoria antes de la intervención.

![El kernel antes y después: la versión que estaba en disco y la que entró en memoria](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/08-kernel.png)

El parcheado no termina en el reinicio. El sistema siguió pidiendo activación de paquetes ya instalados —el mismo patrón que dejó el kernel cuatro meses sin aplicar—, así que el disparador de reinicio quedó como recomendación con dueño y ventana, no como tarea resuelta.

![El disparador pendiente: paquetes instalados que exigen reinicio para entrar en vigor](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/09-unattended.png)

El análisis estático siguió el mismo criterio: cuatro hallazgos bloqueantes que, leídos contra el código servido y probados por comportamiento, resultaron falsos positivos. La herramienta señalaba patrones; el contexto lo puso la lectura.

![Análisis estático: 46 archivos y 244 reglas ejecutadas sobre el código desplegado](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/01-sast.jpeg)

## 7. Incidente de cambio: 47 minutos

**Qué pasó.** Para mitigar el CVE del intérprete se bloqueó la carga de archivos en el servidor web y se apagaron las cargas del intérprete, convencido de que la aplicación no las usaba. La comprobación que sostenía esa conclusión era una búsqueda que devolvió cero coincidencias y que, repetida al día siguiente, devuelve cinco.

**Impacto.** La función de carga quedó fuera de servicio 47 minutos, de 14:22 a 15:09 UTC. Sin pérdida de datos: las peticiones se rechazaban antes de llegar al intérprete y ningún archivo quedó a medias.

**Contención.** La reversión de las 15:09 devolvió el servicio. Esa misma tarde se resolvió por producto, no por parche: se eliminó la carga de archivos de la aplicación, y con la función fuera del código la mitigación volvió a entrar y se quedó. Cierre definitivo a las 15:24.

![Control de carga en vigor y pruebas de respuesta 200 / 415](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/03-mitigacion.jpeg)

**Verificación.** Al día siguiente se repitieron las pruebas contra la configuración cargada y contra el comportamiento: servicio en 200, carga en 415, router en 200 y cero unidades fallidas. La misma pasada evitó declarar eliminado un manejador que seguía en el código: responde 401 —la puerta de sesión corta antes de la ruta—, no 404, y esa diferencia es la que distingue «no existe» de «existe y está detrás del control de acceso».

![Verificación del bloqueo: regla activa, servicio 200, carga 415 y los dos puntos de entrada en 401](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/12-validacion-vector.png)

![El 401 de un manejador conservado: la puerta de sesión corta antes de resolver la ruta](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/10-condicion-401.png)

**Causa raíz.** Una búsqueda mal ejecutada devolvió cero y ese cero se tomó como respuesta. La verificación previa comprobó la configuración, no la premisa.

![Línea de tiempo: de la premisa errónea a la reversión del cambio](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/fig-03-timeline.png)

**Qué cambió.** Cuatro controles obligatorios antes de aplicar cualquier mitigación: la premisa se prueba sobre el artefacto que se sirve; toda búsqueda negativa se repite con otra herramienta; cada cambio lleva su reversión escrita; la verificación se hace contra el comportamiento y no contra el archivo de configuración.

## 8. Controles de borde y preventivos

### Borde

El dominio está detrás de un CDN con WAF y cinco de siete módulos gestionados en marcha; los dos restantes son parciales por límite del plan y quedan anotados como decisión, no como deuda invisible.

![Módulos de seguridad del borde: cinco de siete activos y dos parciales por límite del plan](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/05-cloudflare-security.png)

El cifrado entre el borde y el origen está en modo estricto, con validación del certificado del servidor: el panel lo registró, el 9 de diciembre, como un cambio de 71 días atrás —finales de septiembre—, no de esta intervención. En la ventana de 24 horas, el tráfico servido se reparte entre TLS 1.3 y TLS 1.2, sin versiones anteriores: es una observación de lo que llegó, no una prueba de que el mínimo esté fijado por configuración.

![Cifrado en modo estricto y reparto de versiones de TLS en la ventana de 24 horas](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/06-cloudflare-ssl.png)

El borde no solo publica; filtra. Tres reglas bloquean por firma, una presenta un desafío gestionado y una limita la tasa de peticiones repetidas. Son controles heredados que ya estaban en marcha y que no se modificaron durante la intervención: se documentan como línea base, no como trabajo hecho.

![Reglas del borde en marcha: bloqueo por firma, desafío gestionado y límite de tasa](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/07-cloudflare-reglas.png)

### Origen

El origen no acepta tráfico de cualquiera. El grupo de seguridad de la instancia admite los puertos 80 y 443 solo desde los quince rangos publicados por el proveedor de borde, y el acceso administrativo solo desde una dirección concreta. Es el control que impide que una configuración de DNS revele el servidor y lo deje expuesto sin pasar por el filtro.

**Su límite.** La lista blanca es de IPv4. Los nombres publicados resuelven al borde en las dos familias de direcciones, así que no exponen el origen por esa vía; quedan sin verificar las reglas IPv6 del grupo de seguridad y si la instancia tiene dirección propia de esa familia.

### Puerto 80

El puerto 80 no entrega contenido. Se midieron tres puntos del camino por separado: el borde respondió 301 en la prueba, el servidor web declaró nueve bloques con redirección a HTTPS y el origen no respondió por ese puerto desde la red de prueba. Son tres mediciones del camino, no el seguimiento de las 39 conexiones sin TLS de la ventana, y se hicieron desde una sola red: no se afirma un cierre global.

![Las tres mediciones del puerto 80: borde, configuración del servidor web y origen](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/14-puerto80.png)

### Tráfico

En 30 días el dominio recibió 18,19 mil peticiones; 15,86 mil (87,2 %) no se sirvieron desde la instancia, 1,93 mil (10,6 %) sí y 400 (2,2 %) se sirvieron de caché. Es una medición, no un hallazgo: el panel agrupa bloqueos y desafíos superados por usuarios legítimos, así que el número no distingue ataque de uso normal. Una sola dirección de origen concentró 2,83 mil peticiones (15,6 % del total), y eso admite varias explicaciones —raspador, monitor de disponibilidad, proxy intermedio— sin que el panel las distinga: queda como indicio.

![Reparto del tráfico: lo que no llega al origen, lo que se sirve desde él y lo que se sirve de caché](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/fig-02-trafico.png)

El panel de las últimas 24 horas sirve para lo contrario que la cifra de 30 días: no para presumir de volumen, sino para ver la forma del tráfico y de dónde viene.

![Panel de tráfico del dominio, vista de 24 horas](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/04-cloudflare-overview.png)

### Control preventivo

Se habilitó el servicio de parcheo del kernel en vivo con la suscripción gratuita, sin activar servicios por arrastre y con reversión escrita. Resultado: serie de kernel cubierta, suscripción en línea y cero parches pendientes. Es un control preventivo, no una reparación: no había ningún parche disponible cuando se habilitó. Un día después la máquina ya pedía reinicio por dos paquetes de espacio de usuario, que ese servicio no cubre.

![Estado del parcheo en vivo: serie de kernel cubierta y suscripción en línea](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/13-livepatch.png)

![Las siete capas de defensa y el estado de cada una tras la intervención](/assets/img/SOC/gestion-vulnerabilidades-aws-08-12-26/fig-01-capas.png)

## 9. Riesgo residual y excepciones

| Categoría | Estado | Responsable | Revisión |
| --- | --- | --- | --- |
| Endurecimiento del propio host | En curso, primera ventana disponible | Responsable del activo | Esta semana |
| Dependencia de una sola capa perimetral | Identificada, segunda capa en preparación | Responsable del activo | 15 de enero de 2027 |
| Acceso administrativo | Revisado, con controles pendientes | Responsable del activo | 15 de enero de 2027 |
| Gestión de identidades en el proveedor | Pendiente | Responsable del activo | 15 de enero de 2027 |
| Activación de parches de espacio de usuario | Recurrente, sin disparador automático | Responsable del activo | Decisión pendiente |
| Copias de seguridad y restauración | Sin procedimiento ni prueba de recuperación | Responsable del activo | 15 de enero de 2027 |
| Cifrado de datos en reposo | Sin verificar ni en el volumen ni en la base | Responsable del activo | 15 de enero de 2027 |
| Metadatos de la instancia | Sin verificar su versión | Responsable del activo | 15 de enero de 2027 |
| Detección en el endpoint | Fuera de alcance | Responsable del activo | Bloqueado por recursos |

Los datos de clientes viven en una base de 268 KB con una copia puntual hecha antes del cambio, en el mismo host, sin periodicidad, sin retención fuera del volumen y sin restauración probada: frente a un fallo de disco no hay respaldo, hay un duplicado. Tampoco tiene cifrado propio. No es un hallazgo de esta intervención, pero un informe sobre un activo de producción que no lo dice está incompleto.

Quedan diez excepciones registradas, cada una con dueño, motivo y fecha de revisión. La undécima se cerró al verificar el parche del intérprete: no era una excepción, era un dato mal leído. Un riesgo aceptado sin dueño, fecha y disparador de reapertura no es una aceptación: es una omisión con formato de decisión.

## 10. Indicadores

| Indicador | Valor | Lectura |
| --- | --- | --- |
| Parches pendientes | 55 → 0 | Cerrado con reinicio efectivo |
| Exposición del kernel | 119 días | Instalado en agosto, activado en diciembre |
| Hallazgos con acción remediados en plazo | 0 de 2 | Ninguno de los dos se remedió en plazo |
| Falsos positivos del análisis estático | 4 de 4 | La herramienta no distingue contexto |
| Coste del error de diagnóstico | 47 minutos | Función caída, sin pérdida de datos |
| CVE explotables identificados | 0 de 5 | Dos no aplicaban y uno ya estaba parcheado |

## 11. Conclusiones y recomendaciones

**Conclusiones.** La exposición real de la máquina no estaba en los CVE que el informe destacaba, sino en un estado del sistema que ninguna alerta medía. El control que faltaba no era una herramienta: era un disparador que obligara a activar lo instalado y una segunda lectura de las conclusiones antes de publicarlas.

**Recomendaciones**, por orden de impacto y esfuerzo:

1. **Cerrar la capa del host** con un cortafuegos local y reglas por defecto: es la única barrera que sigue funcionando si el borde falla. Esfuerzo bajo, reversión inmediata.
2. **Fijar el disparador de reinicio** para los parches de espacio de usuario, con ventana y verificación. Sin él, el ciclo se repite.
3. **Revisar el acceso administrativo** y la gestión de identidades en el proveedor antes del 15 de enero de 2027.
4. **Mantener la disciplina de evidencia**: ninguna conclusión de seguridad se publica sin una segunda lectura contra la fuente original.

## Anexo A. Índice de evidencia

Cada imagen aparece junto a la afirmación que sostiene; este anexo solo las ordena. Las capturas salen de la consola del proveedor y de la propia máquina, con dominio, cuenta, rutas y nombres internos tapados.

| Evidencia | Qué demuestra | Sección |
| --- | --- | --- |
| `fig-04-matriz-riesgo` | Evaluación cualitativa antes y después de la intervención | 5 |
| `02-inventario` | Versión instalada contra versión en ejecución, kernels y arranques | 4 |
| `11-validacion-sistema` | Fecha, kernel en memoria, cero actualizables y cero unidades fallidas | 6 |
| `08-kernel` | Salto de kernel: ocho actualizaciones instaladas y 119 días de exposición | 6 |
| `09-unattended` | Paquetes instalados que exigen reinicio para entrar en vigor | 6 |
| `01-sast` | Análisis estático: 46 archivos y 244 reglas | 6 |
| `fig-03-timeline` | Cronología del incidente de cambio y su reversión | 7 |
| `03-mitigacion` | Control de carga en vigor y pruebas de 200 / 415 | 7 |
| `12-validacion-vector` | Regla activa, servicio 200, carga 415 y dos puntos de entrada en 401 | 7 |
| `10-condicion-401` | Un manejador conservado responde 401, no 404 | 7 |
| `05-cloudflare-security` | Módulos de seguridad del borde: cinco de siete activos | 8 |
| `06-cloudflare-ssl` | Cifrado en modo estricto y versiones de TLS servidas | 8 |
| `07-cloudflare-reglas` | Reglas de bloqueo, desafío gestionado y límite de tasa | 8 |
| `14-puerto80` | Tres mediciones del puerto 80: borde, servidor web y origen | 8 |
| `fig-02-trafico` | Reparto del tráfico entre origen, caché y lo no servido | 8 |
| `04-cloudflare-overview` | Panel de tráfico del dominio, vista de 24 horas | 8 |
| `13-livepatch` | Serie de kernel cubierta y suscripción en línea | 8 |
| `fig-01-capas` | Siete capas de defensa y el estado de cada una | 8 |

## Anexo B. Verificación

```bash
# inventario: instalado contra en ejecución
uname -r; uptime -s; lsb_release -ds
dpkg-query -W -f='${Package} ${Version}\n' nginx php8.5-fpm openssl libc6 systemd
apt list --upgradable | grep -c upgradable

# un CVE se verifica en el aviso del fabricante, no en el índice de versiones
curl -s https://ubuntu.com/security/CVE-2026-109618 \
  | sed 's/<[^>]*>/ /g' | tr '\n' ' ' | tr -s ' ' | grep -o 'resolute Fixed in [^ ]*'
# resolute Fixed in 8.5.4-0ubuntu1.5

# el control de carga, sobre lo que se sirve
curl -sk -o /dev/null -w '%{http_code}\n' -H 'Host: ejemplo.com' https://127.0.0.1/app/
curl -sk -o /dev/null -w '%{http_code}\n' -H 'Host: ejemplo.com' \
  -F 'file=@/etc/hostname' 'https://127.0.0.1/app/index.php?action=upload'   # 415

# estado del sistema
systemctl --failed --no-pager --no-legend
```

**Límites del informe.** El control de carga actúa sobre el encabezado `Content-Type: multipart/form-data` literal; no se probaron variantes de codificación ni otros puntos de entrada del intérprete. Se afirma «vía conocida bloqueada», no «vector cerrado». El dominio, la instancia y la red se describen en abstracto. Las imágenes son cuatro figuras propias y catorce capturas de consola y de panel, con los identificadores tapados. Quedan fuera del alcance, y por eso no se afirman: copias de seguridad y restauración, cifrado en reposo, versión de los metadatos de instancia y detección dentro del host.
