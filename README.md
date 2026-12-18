# maxibarcia.github.io

Sitio personal de Maxi Barcia (`https://maxibarcia.github.io/`) construido con **Hugo** y el tema
Nerdy personalizado (fork `MaxiBarcia/maxibarcia-hugo`, MIT).

## Estructura

| Ruta | Qué es |
|---|---|
| `exampleSite/hugo.yaml` | Configuración del sitio (`baseURL`, menú, módulos, Goldmark) |
| `exampleSite/content/posts/` | Los 120 writeups (Markdown con front matter Hugo) |
| `exampleSite/content/writeups/` | Página catálogo `/writeups/` (lee `data/writeups.yaml`) |
| `exampleSite/data/` | Sidebar, terminal, proyectos destacados y catálogo `writeups.yaml` |
| `exampleSite/data/writeups.yaml` | 120 writeups con título, fecha, descripción, URL, tags, filtros y miniatura local |
| `exampleSite/static/assets/img/` | Imágenes y videos de los posts (rutas `/assets/img/...` intactas) |
| `exampleSite/assets/images/` | Miniaturas de `/writeups/` y banners de proyectos |
| `layouts/`, `assets/` | Tema y personalizaciones (Hugo + Tailwind) |
| `tools/check-posts.py` | Guard de publicación: revisa los `.md` de `exampleSite/content/posts/` |
| `tools/check-built.py` | Verificación del `public/` generado: posts, enlaces, imágenes e identidad |

## Desarrollo local

Requiere **Hugo Extended 0.172.3**, Node 24+ y Python 3.

```powershell
npm ci
# anteponer Hugo al PATH si no está instalado globalmente
npm run server:local     # http://localhost:1313/
npm run build            # genera exampleSite/public/
```

## Validación

```powershell
python tools/check-posts.py
npm run build
python tools/check-built.py exampleSite/public
```

El guard `check-posts.py` es el port del usado con Jekyll (mismos patrones, mismo baseline
`tools/check-posts.baseline`, mismo código de salida). `check-built.py` comprueba que los 120 posts
tienen página en su URL canónica (`/posts/<slug>/` y las dos URLs con `permalink` propio), que no hay
enlaces/recursos internos rotos, que no quedan Liquid ni HTML crudo omitido, y que no aparece `Nyx`
en el HTML.

## Publicación

`.github/workflows/validate.yml` corre el guard y el build en cada push/PR.
`.github/workflows/pages-deploy.yml` instala Hugo 0.172.3 (SHA-256 verificado), ejecuta `npm ci`,
construye el sitio, verifica `exampleSite/public/` y lo publica en GitHub Pages.

## Front matter de un post

```yaml
---
title: "..."
date: 2026-01-01
description: "..."
tags: [tag1, tag2]
categories: [soc]
image: /assets/img/.../banner.png   # opcional
url: /posts/<slug>/                 # conserva la URL pública; no cambiarlo
---
```

Los writeups que aparecen en `/writeups/` se listan en `exampleSite/data/writeups.yaml` y su
miniatura local vive en `exampleSite/assets/images/writeups/`.

## Licencia

MIT.
