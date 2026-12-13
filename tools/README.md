# Herramientas del sitio

Las reglas completas están en **`M:\IAs\compartido\publicacion-web.md`** (contrato de publicación).
Este archivo solo explica las herramientas que hacen cumplir ese contrato.

| Archivo | Para qué | Corre en |
|---|---|---|
| `check-posts.py` | **Guard de publicación.** 11 reglas bloqueantes: embeds de Obsidian, imágenes inexistentes, marcadores de borrador, rutas del laboratorio, front matter incompleto, codificación rota, BOM, nombre de archivo, enlaces internos rotos, formato de portada y extensión de imagen. | Local y CI (Python 3.9+) |
| `check-posts.baseline` | Defectos ya publicados que el CI tolera para no dejar el histórico en rojo. Cualquier defecto **nuevo** sigue bloqueando. Solo lo toca el Gerente. | — |
| `validate-images.ps1` | Validador de imágenes para PowerShell (Windows). Redundante con el guard, se mantiene para uso local. | Windows |
| `test.sh` | Build + `htmlproofer` completo, igual que el CI. | Linux/macOS |
| `hooks/pre-commit` | **Hook local.** Corre el guard estricto sobre los posts del commit y frena antes de que el error salga de la máquina. | Git (bash) |
| `run.sh`, `fix-image-paths.ps1` | Utilidades de servido local y corrección de rutas. | — |

## Qué bloquea el guard

| # | Regla | Por qué |
|---|---|---|
| 1 | Embed de Obsidian `![[...]]` | Jekyll lo publica como texto literal |
| 2 | Imagen referenciada que no existe | Imagen rota en el sitio |
| 3 | Marcador `[INSERTAR CAPTURA]` | Texto de trabajo a la vista |
| 4 | Ruta del laboratorio (`M:\IAs`, `C:\Users`) | Fuga de estructura interna |
| 5 | Front matter ausente, sin `title`, `description` o `categories` | Chirpy no genera la página o sale sin vista previa |
| 6 | Codificación rota (`Ã`, `Â`, `U+FFFD`) | El `.md` se reescribió con `Get-Content` (E-22) |
| 7 | BOM al inicio | El front matter no se detecta |
| 8 | Nombre fuera de `YYYY-MM-DD-slug.md` | Jekyll **no lo publica** y el archivo queda huérfano |
| 9 | Enlace interno roto (`/assets/...`, `/posts/...`) | 404 en el sitio |
| 10 | Portada fuera de formato: < 1200 px de ancho, ratio con menos del 88 % visible, > 6 MB, o sin `alt` | El tema recorta a 40:21 y corta el título |
| 11 | Imagen de 0 bytes o extensión no permitida | Archivo inservible o servido como descarga |

**Avisos (no bloquean):** `title` > 70 o `description` > 220 caracteres, tags en mayúsculas,
imágenes de más de 1,5 MB, imagen sin `alt`, nombre fuera de `YYYY-MM-DD-slug.md` en minúsculas.

## Modo estricto y el histórico

Los 121 posts anteriores al **2026-12-01** tienen defectos de forma que no se van a reescribir.
El guard los marca `[histórico]` y solo avisa.

```sh
python3 tools/check-posts.py                      # todo el sitio, con baseline
python3 tools/check-posts.py --strict _posts/mi-post.md   # mi post, sin indulgencia
python3 tools/check-posts.py --baseline           # reescribir el baseline (solo Gerente)
```

Un post con fecha ≥ 2026-12-01 ya es estricto por defecto. Un archivo nuevo **nunca** entra al
baseline: si aparece ahí, se quiso tapar el error.

## Flujo de publicación

```
borrador en Obsidian
  → copiar a _posts/ + assets/img/
  → python3 tools/check-posts.py --strict _posts/mi-post.md
  → OK por archivo de Maxi
  → commit explícito (nunca git add -A) → push
  → validate.yml        guard completo + guard estricto del PR + build + htmlproofer
  → pages-deploy.yml    guard + build + htmlproofer + deploy
  → abrir la URL real y comprobar que responde 200 y que la portada se ve
```

El guard corre dos veces a propósito: en el PR para avisar temprano, y en el deploy porque es la
última barrera antes de que el contenido sea público. Si alguien saltea la protección de rama, el
deploy igual se frena.

**Cuando el CI falla no se re-ejecuta para que pase.** Se lee el error, se corrige el archivo y se
vuelve a subir.

## Hook local (opcional, recomendado)

Frena el commit antes de que el error llegue a GitHub. Una vez por clon:

```sh
git config core.hooksPath tools/hooks
```

Corre `check-posts.py --strict` sobre los posts del commit y rechaza imágenes de 0 bytes. Si el
commit no toca posts, no hace nada. Escape para commits que no son de contenido:
`git commit --no-verify`. Detecta un intérprete de Python que **funcione** de verdad: en Windows el
alias `python3` de la Store existe pero falla, así que se prueba `python3`, `python` y `py` con una
ejecución real.

El guard nació de un defecto real: un post escrito en Obsidian arrastraba embeds `![[Pasted image
....png]]` que Markdown no entiende, Jekyll publicaba como texto literal, el build no fallaba y
`htmlproofer` no lo detectaba. Se descubría cuando alguien abría la página.

## Comandos útiles

```sh
# validar todo el sitio
python3 tools/check-posts.py

# validar solo el que estás escribiendo, sin indulgencia
python3 tools/check-posts.py --strict _posts/2026-11-16-wazuh-sysmon-lsass-triage-l1.md

# ver también los errores conocidos (ignorando el baseline)
mv tools/check-posts.baseline /tmp/ && python3 tools/check-posts.py

# el sitio completo, como el CI
bash tools/test.sh
```

## Codificación: la trampa que costó un post entero

`Get-Content` de PowerShell 5.1 lee como ANSI todo archivo UTF-8 sin BOM. Escribirlo después con
`WriteAllText` deja el texto doblemente codificado: `Gestión` → `GestiÃ³n`. Pasó el 2026-12-13
(E-22) y `check-posts.py` no lo detectaba porque no miraba la codificación; ahora sí.

- **Prohibido** reescribir un `.md` con `Get-Content` + `WriteAllText` / `Set-Content` / `Out-File`.
- Usar el editor, o `python` con `encoding='utf-8'` explícito.
- Verificar leyendo los **bytes**, no la consola: la consola muestra `�` aunque el archivo esté bien.
