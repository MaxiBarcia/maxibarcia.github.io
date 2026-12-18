#!/usr/bin/env python3
"""Verificación del sitio Hugo generado (H-0020 C-2, C-3, C-6).

Uso: python3 tools/check-built.py [exampleSite/public]

Comprueba:
  - cada post de exampleSite/content/posts tiene su página en public/<url>/index.html
  - todos los enlaces y recursos internos (href/src) resuelven a un archivo existente
  - no quedan marcas de HTML crudo omitido por Goldmark ni Liquid sin convertir
  - 0 apariciones de la identidad vieja (Nyx) en el HTML
Salida: 0 si todo pasa, 1 si hay fallos.
"""
from __future__ import annotations

import os
import re
import sys
import urllib.parse

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONTENT_POSTS = os.path.join(RAIZ, "exampleSite", "content", "posts")
DEFAULT_PUBLIC = os.path.join(RAIZ, "exampleSite", "public")

SKIP_PREFIXES = ("http://", "https://", "//", "data:", "mailto:", "javascript:", "#")
RE_ATTR = re.compile(r'(?:^|\s)(?:href|src)="([^"]+)"')
RE_NYX = re.compile(r"\bNyx\b")
RE_ARTICLE = re.compile(r"<article\b.*?</article>", re.S)


def post_urls():
    urls = []
    for name in sorted(os.listdir(CONTENT_POSTS)):
        if not name.endswith(".md") or name == "_index.md":
            continue
        with open(os.path.join(CONTENT_POSTS, name), encoding="utf-8", errors="replace") as fh:
            head = fh.read(8192)
        m = re.search(r"^url:\s*(\S+)", head, re.M)
        if not m:
            urls.append((name, None))
            continue
        urls.append((name, m.group(1).strip("\"'").strip("/")))
    return urls


def main() -> int:
    public = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_PUBLIC
    if not os.path.isdir(public):
        print(f"ERROR: no existe {public}")
        return 1

    fails = []

    # 1) posts publicados
    posts = post_urls()
    missing_pages = []
    for name, url in posts:
        if not url:
            missing_pages.append(f"{name} (sin url en front matter)")
            continue
        page = os.path.join(public, url.replace("/", os.sep), "index.html")
        if not os.path.isfile(page):
            missing_pages.append(f"{name} -> /{url}/")
    if missing_pages:
        fails.append(f"posts sin página generada ({len(missing_pages)}): {missing_pages[:5]}")
    if len(posts) == 0:
        fails.append("no se encontraron posts en exampleSite/content/posts")

    # 2) enlaces internos, recursos, identidad y restos de plantilla
    broken = {}
    nyx_identidad = 0
    nyx_contenido = 0
    raw_omitted = 0
    liquid = []
    html_count = 0
    for dp, _, fs in os.walk(public):
        for fn in fs:
            if not fn.endswith(".html"):
                continue
            html_count += 1
            path = os.path.join(dp, fn)
            with open(path, encoding="utf-8", errors="replace") as fh:
                s = fh.read()
            nyx_total = len(RE_NYX.findall(s))
            nyx_body = sum(len(RE_NYX.findall(a)) for a in RE_ARTICLE.findall(s))
            nyx_identidad += nyx_total - nyx_body
            nyx_contenido += nyx_body
            raw_omitted += s.count("raw HTML omitted")
            if "{% include" in s or "{% assign" in s:
                liquid.append(os.path.relpath(path, public))
            for m in RE_ATTR.finditer(s):
                u = m.group(1)
                if u.startswith(SKIP_PREFIXES):
                    continue
                parsed = urllib.parse.urlparse(u)
                p = urllib.parse.unquote(parsed.path)
                if not p:
                    continue
                if p.startswith("/"):
                    target = os.path.join(public, p.lstrip("/").replace("/", os.sep))
                else:
                    target = os.path.normpath(os.path.join(dp, p.replace("/", os.sep)))
                if p.endswith("/"):
                    target = os.path.join(target, "index.html")
                if os.path.isdir(target):
                    target = os.path.join(target, "index.html")
                if not os.path.exists(target):
                    broken.setdefault(u, []).append(os.path.relpath(path, public))

    if nyx_identidad:
        fails.append(f"apariciones de 'Nyx' en la identidad/plantilla del sitio: {nyx_identidad}")
    if raw_omitted:
        fails.append(f"marcas 'raw HTML omitted' en HTML: {raw_omitted}")
    if liquid:
        fails.append(f"Liquid sin convertir en {len(liquid)} páginas: {liquid[:3]}")
    if broken:
        fails.append(f"enlaces/recursos internos roto(s): {len(broken)}")
        for u, files in sorted(broken.items())[:10]:
            fails.append(f"  {u} (en {files[0]})")

    print(f"HTML revisadas: {html_count}")
    print(f"posts en contenido: {len(posts)}")
    print(f"posts con página: {len(posts) - len(missing_pages)}")
    print(f"enlaces/recursos internos rotos: {len(broken)}")
    print(f"apariciones de 'Nyx' en identidad/plantilla: {nyx_identidad}")
    print(f"menciones de 'Nyx' dentro del contenido de posts (histórico): {nyx_contenido}")
    print(f"marcas 'raw HTML omitted': {raw_omitted}")

    if fails:
        print("\nFALLOS:")
        for f in fails:
            print(" -", f)
        return 1
    print("\nresultado: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
