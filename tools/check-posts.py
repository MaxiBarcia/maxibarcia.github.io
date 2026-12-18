#!/usr/bin/env python3
"""Guard de publicación del sitio.

Corre en local y en el CI (ubuntu-latest) y bloquea lo que rompe una página
publicada o publica algo que no debía salir.

Bloqueantes:
  1. embeds de Obsidian  ![[imagen.png]]        -> Jekyll los publica como texto
  2. imágenes referenciadas que no existen      -> imagen rota
  3. marcadores de borrador  [INSERTAR CAPTURA] -> texto de trabajo publicado
  4. rutas absolutas del laboratorio            -> fuga de infraestructura
  5. front matter ausente, sin title o sin cerrar
  6. codificación rota o doble (Ã / Â / U+FFFD) -> acentos corruptos (E-22)
  7. BOM al inicio                              -> el front matter no se detecta
  8. nombre de archivo fuera de YYYY-MM-DD-slug.md
  9. enlaces internos rotos  (/assets/..., /posts/...)
 10. portada (`image.path`) con ratio distinto de 40:21 o ancho < 1200
 11. extensión de imagen no permitida o archivo de 0 bytes

Avisos (no bloquean):
  - description o title más largos de lo que muestran Google y las tarjetas
  - tags con mayúsculas
  - imágenes del cuerpo de más de 1,5 MB, portada de más de 800 KB
  - imagen sin texto alternativo

Las reglas 6 a 11 se aplican en modo bloqueante a los posts con fecha
>= UMBRAL_ESTRICTO. Los anteriores solo avisan: son histórico y no se
reescriben para pasar el guard. `--strict` fuerza todo.

Copia portada de Jekyll → Hugo del mismo guard (H-0020 R-3):
mismos patrones, mismo baseline, mismo exit code; solo cambian las rutas
(fuente en exampleSite/content/posts, assets en exampleSite/static).

Uso:
    python3 tools/check-posts.py                      # todo, con baseline
    python3 tools/check-posts.py exampleSite/content/posts/x.md
    python3 tools/check-posts.py --strict exampleSite/content/posts/x.md
    python3 tools/check-posts.py --baseline           # reescribe el baseline
Salida: 0 si todo pasa, 1 si hay bloqueantes nuevos.
"""
from __future__ import annotations

import datetime as dt
import os
import re
import struct
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POSTS = os.path.join(RAIZ, "exampleSite", "content", "posts")
STATIC = os.path.join(RAIZ, "exampleSite", "static")
BASELINE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "check-posts.baseline")

# desde esta fecha las reglas nuevas bloquean; antes solo avisan
UMBRAL_ESTRICTO = dt.date(2026, 12, 1)

RATIO_PORTADA = 40 / 21
# el tema hace object-fit: cover, así que recorta. Lo que importa es cuánta
# imagen sobrevive: 1.905 exacto = 100 %. Se avisa bajo 95 % y se bloquea bajo 88 %.
VISIBLE_AVISO = 0.95
VISIBLE_BLOQUEO = 0.88
ANCHO_MINIMO_PORTADA = 1200
PESO_PORTADA_OK = 800 * 1024
PESO_PORTADA_MAX = 6 * 1024 * 1024
PESO_CUERPO_OK = 1.5 * 1024 * 1024
EXT_IMAGEN = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg"}
RUTAS_FIJAS = {"/", "/page2", "/categories", "/tags", "/archives", "/about", "/feed.xml"}

PATRONES_PROHIBIDOS = [
    ("embed", re.compile(r"!\[\[[^\]]+\]\]"), "embed de Obsidian (![[...]]): Jekyll lo publica como texto"),
    ("marcador", re.compile(r"\[INSERTAR CAPTURA[^\]]*\]"), "marcador de borrador visible en el post"),
    ("ruta-lab", re.compile(r"[A-Za-z]:\\\\?IAs"), "ruta absoluta del laboratorio (M:\\IAs)"),
    ("ruta-lab", re.compile(r"/mnt/datos"), "ruta del disco del servidor del laboratorio"),
    ("ruta-lab", re.compile(r"estudio_1/"), "ruta interna del cerebro del laboratorio"),
    ("codificacion", re.compile(r"[\u00c3\u00c2\ufffd]"), "texto doblemente codificado (Ã, Â o U+FFFD): el .md se reescribió con Get-Content"),
]

RE_IMG = re.compile(r"!\[([^\]]*)\]\((?:<([^>]+)>|([^)\s]+))(?:\s+\"[^\"]*\")?\)")
RE_LINK = re.compile(r"(?<!\!)\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
# igual que Jekyll (DATE_FILENAME_MATCHER): mes y día pueden ser de un dígito
RE_NOMBRE = re.compile(r"^(\d{4})-(\d{1,2})-(\d{1,2})-(.+)\.md$")
RE_SLUG_ESTRICTO = re.compile(r"^\d{4}-\d{2}-\d{2}-[a-z0-9]+(?:-[a-z0-9]+)*\.md$")
# la página índice de la sección no es un post
IGNORAR = {"_index.md"}


def cargar_baseline() -> set:
    if not os.path.exists(BASELINE):
        return set()
    with open(BASELINE, encoding="utf-8") as fh:
        return {l.strip() for l in fh if l.strip() and not l.startswith("#")}


def clave(err) -> str:
    return f"{err[1].split(':')[0]}|{err[0]}"


def front_matter(texto: str):
    m = re.match(r"^---\r?\n(.*?)\r?\n---[ \t]*\r?\n", texto, re.S)
    return m.group(1) if m else None


def leer_bloque(fm: str, clave_nombre: str):
    """Devuelve el texto del bloque `clave:` (inline o multilinea)."""
    m = re.search(rf"^{clave_nombre}:[ \t]*(.*)$((?:\r?\n(?:[ \t]+.*|-.*))*)?", fm, re.M)
    if not m:
        return None
    return (m.group(1) + m.group(2)).strip()


def leer_lista(fm: str, nombre: str):
    bloque = leer_bloque(fm, nombre)
    if bloque is None:
        return None
    if bloque.startswith("["):
        interior = bloque.strip().strip("[]")
        return [t.strip().strip("\"'") for t in interior.split(",") if t.strip()]
    items = []
    for linea in bloque.split("\n"):
        s = re.sub(r"^\s*-\s*", "", linea).strip().strip("\"'")
        if s:
            items.append(s)
    return items


def tam_imagen(ruta: str):
    """(ancho, alto) sin dependencias externas. None si no se puede leer."""
    try:
        with open(ruta, "rb") as fh:
            head = fh.read(64)
            if head[:8] == b"\x89PNG\r\n\x1a\n":
                w, h = struct.unpack(">II", head[16:24])
                return w, h
            if head[:6] in (b"GIF87a", b"GIF89a"):
                w, h = struct.unpack("<HH", head[6:10])
                return w, h
            if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
                fh.seek(12)
                while True:
                    cab = fh.read(8)
                    if len(cab) < 8:
                        return None
                    tipo = cab[:4]
                    largo = struct.unpack("<I", cab[4:])[0]
                    if tipo == b"VP8X":
                        datos = fh.read(10)
                        w = (datos[4] | datos[5] << 8 | datos[6] << 16) + 1
                        h = (datos[7] | datos[8] << 8 | datos[9] << 16) + 1
                        return w, h
                    if tipo == b"VP8 ":
                        datos = fh.read(10)
                        if datos[3:6] == b"\x9d\x01\x2a":
                            w = struct.unpack("<H", datos[6:8])[0] & 0x3FFF
                            h = struct.unpack("<H", datos[8:10])[0] & 0x3FFF
                            return w, h
                        return None
                    fh.seek(largo + (largo & 1), 1)
            if head[:2] == b"\xff\xd8":
                fh.seek(2)
                while True:
                    b = fh.read(1)
                    while b and b != b"\xff":
                        b = fh.read(1)
                    while b == b"\xff":
                        b = fh.read(1)
                    if not b:
                        return None
                    marcador = b[0]
                    if marcador in (0xD8, 0xD9) or 0xD0 <= marcador <= 0xD7:
                        continue
                    largo = struct.unpack(">H", fh.read(2))[0]
                    if marcador in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
                                    0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                        fh.read(1)
                        h, w = struct.unpack(">HH", fh.read(4))
                        return w, h
                    fh.seek(largo - 2, 1)
            if head[:5] == b"<?xml" or head[:4] == b"<svg":
                datos = head.decode("utf-8", "ignore")
                vb = re.search(r'viewBox="\s*[-\d.]+[\s,]+[-\d.]+[\s,]+([\d.]+)[\s,]+([\d.]+)', datos)
                if vb:
                    return int(float(vb.group(1))), int(float(vb.group(2)))
    except Exception:
        return None
    return None


def resolver(ruta_post: str, destino: str):
    """Ruta en disco para un destino interno, o None si es externo/ancla."""
    if destino.startswith(("http://", "https://", "//", "data:", "mailto:", "#")):
        return None
    limpio = destino.split("#")[0].split("?")[0]
    if not limpio:
        return None
    if limpio.startswith("/"):
        return os.path.join(STATIC, limpio.lstrip("/")), limpio
    return os.path.join(os.path.dirname(ruta_post), limpio), limpio


def urls_publicadas():
    """URLs canónicas (url: del front matter Hugo) de todos los posts."""
    urls = set()
    for f in os.listdir(POSTS):
        if not f.endswith(".md") or f in IGNORAR:
            continue
        with open(os.path.join(POSTS, f), encoding="utf-8", errors="replace") as fh:
            m = re.search(r"^url:\s*(\S+)", fh.read(), re.M)
        if m:
            urls.add(m.group(1).strip("\"'").rstrip("/") or "/")
    return urls


URLS_POSTS = urls_publicadas()


def existe_pagina(limpio: str) -> bool:
    sin_barra = limpio.rstrip("/") or "/"
    if sin_barra in RUTAS_FIJAS or sin_barra in URLS_POSTS:
        return True
    if sin_barra.startswith("/writeups"):
        return True
    if sin_barra.startswith(("/tags/", "/categories/")):
        return True
    return False


def revisar(ruta: str, estricto: bool, errores: list, avisos: list) -> None:
    rel = os.path.relpath(ruta, RAIZ).replace(os.sep, "/")
    crudo = open(ruta, "rb").read()

    fecha = None
    m = RE_NOMBRE.match(os.path.basename(ruta))
    if m:
        try:
            fecha = dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            fecha = None
    nuevo = estricto or fecha is None or fecha >= UMBRAL_ESTRICTO

    def error(tipo, msg):
        if nuevo:
            errores.append((tipo, msg))
        else:
            avisos.append(f"[histórico] {msg}")

    # --- codificación ---
    if crudo.startswith(b"\xef\xbb\xbf"):
        error("bom", f"{rel}: empieza con BOM; el front matter no se detecta")
        crudo = crudo[3:]
    try:
        texto = crudo.decode("utf-8")
    except UnicodeDecodeError as exc:
        errores.append(("codificacion", f"{rel}: no es UTF-8 válido ({exc.reason} en byte {exc.start})"))
        return

    if fecha is None:
        error("nombre", f"{rel}: Jekyll no lo publica — el nombre debe ser YYYY-MM-DD-slug.md con fecha válida")
    elif not RE_SLUG_ESTRICTO.match(os.path.basename(ruta)):
        avisos.append(f"{rel}: nombre fuera de YYYY-MM-DD-slug.md en minúsculas; la URL queda con mayúsculas o guiones dobles")

    # --- front matter ---
    fm = front_matter(texto)
    if fm is None:
        errores.append(("frontmatter", f"{rel}: sin front matter válido (Chirpy no genera la página)"))
        return

    titulo = leer_bloque(fm, "title")
    if not titulo:
        errores.append(("frontmatter", f"{rel}: front matter sin 'title'"))
    else:
        limpio = titulo.strip("\"'")
        if len(limpio) > 70:
            avisos.append(f"{rel}: title de {len(limpio)} caracteres (Google corta cerca de 60)")

    desc = leer_bloque(fm, "description")
    if not desc:
        error("frontmatter", f"{rel}: front matter sin 'description' (es lo que se ve al compartir)")
    else:
        limpio = desc.strip().strip("\"'").strip(">-").strip()
        if len(limpio) > 220:
            avisos.append(f"{rel}: description de {len(limpio)} caracteres (las tarjetas cortan cerca de 200)")

    cats = leer_lista(fm, "categories")
    if not cats:
        error("frontmatter", f"{rel}: front matter sin 'categories'")

    tags = leer_lista(fm, "tags")
    if tags is None:
        error("frontmatter", f"{rel}: front matter sin 'tags'")
    else:
        for t in tags:
            if t != t.lower() and re.search(r"[A-Z]", t) and not re.search(r"[a-z][A-Z]", t):
                avisos.append(f"{rel}: tag '{t}' en mayúsculas (el resto del sitio usa minúsculas)")

    # --- patrones prohibidos ---
    for tipo, patron, motivo in PATRONES_PROHIBIDOS:
        for hallado in patron.finditer(texto):
            linea = texto[: hallado.start()].count("\n") + 1
            error(tipo, f"{rel}:{linea}: {motivo} -> {hallado.group(0)[:60]}")

    # --- imágenes del cuerpo ---
    for alt, destino_ang, destino_plano in RE_IMG.findall(texto):
        destino = (destino_ang or destino_plano).strip()
        resuelto = resolver(ruta, destino)
        if resuelto is None:
            continue
        archivo, limpio = resuelto
        linea = texto[: texto.find(destino)].count("\n") + 1
        if not os.path.exists(archivo):
            errores.append(("imagen", f"{rel}:{linea}: imagen inexistente -> {destino}"))
            continue
        peso = os.path.getsize(archivo)
        if peso == 0:
            errores.append(("imagen", f"{rel}:{linea}: imagen vacía (0 bytes) -> {destino}"))
            continue
        ext = os.path.splitext(archivo)[1].lower()
        if ext not in EXT_IMAGEN:
            error("imagen-formato", f"{rel}:{linea}: extensión no permitida {ext} -> {destino}")
        if peso > PESO_CUERPO_OK:
            avisos.append(f"{rel}:{linea}: imagen de {peso/1024/1024:.1f} MB, conviene comprimirla -> {destino}")
        if not alt.strip():
            avisos.append(f"{rel}:{linea}: imagen sin texto alternativo -> {destino}")

    # --- portada (Hugo: image es una ruta string) ---
    portada = leer_bloque(fm, "image")
    if portada:
        destino = portada.strip().strip("\"'")
        resuelto = resolver(ruta, destino)
        if resuelto is None:
            error("portada", f"{rel}: 'image' debe ser una ruta local, no una URL")
        else:
            archivo, _ = resuelto
            if not os.path.exists(archivo):
                errores.append(("portada", f"{rel}: portada inexistente -> {destino}"))
            else:
                ext = os.path.splitext(archivo)[1].lower()
                if ext not in EXT_IMAGEN - {".gif"}:
                    error("portada-formato", f"{rel}: portada en {ext}, no permitida")
                peso = os.path.getsize(archivo)
                if peso > PESO_PORTADA_MAX:
                    error("portada-peso", f"{rel}: portada de {peso/1024/1024:.1f} MB (máximo 6 MB)")
                elif peso > PESO_PORTADA_OK:
                    avisos.append(f"{rel}: portada de {peso/1024:.0f} KB (conviene bajarla de 800 KB)")
                dims = tam_imagen(archivo)
                if dims:
                    w, h = dims
                    if w < ANCHO_MINIMO_PORTADA:
                        error("portada-tamano", f"{rel}: portada de {w}px de ancho (mínimo {ANCHO_MINIMO_PORTADA})")
                    if h:
                        ratio = w / h
                        visible = min(ratio, RATIO_PORTADA) / max(ratio, RATIO_PORTADA)
                        detalle = (f"{rel}: portada {w}x{h} (ratio {ratio:.2f}); el tema recorta a "
                                   f"40:21 = 1.905 y sobrevive el {visible * 100:.0f} %")
                        if visible < VISIBLE_BLOQUEO:
                            error("portada-ratio", detalle)
                        elif visible < VISIBLE_AVISO:
                            avisos.append(detalle + " - conviene rehacerla a 2400x1260")
                else:
                    avisos.append(f"{rel}: no se pudo medir la portada {destino}")

    # --- enlaces internos ---
    for texto_enlace, destino in RE_LINK.findall(texto):
        destino = destino.strip()
        if destino.startswith(("http://", "https://", "//", "mailto:", "data:", "#")):
            continue
        resuelto = resolver(ruta, destino)
        if resuelto is None:
            continue
        archivo, limpio = resuelto
        linea = texto[: texto.find(destino)].count("\n") + 1
        if limpio.startswith("/"):
            if "/assets/" in limpio or "/files/" in limpio:
                if not os.path.exists(archivo):
                    error("enlace", f"{rel}:{linea}: archivo enlazado inexistente -> {destino}")
            elif not existe_pagina(limpio):
                error("enlace", f"{rel}:{linea}: página enlazada inexistente -> {destino}")


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    flags = {a for a in sys.argv[1:] if a.startswith("--")}
    estricto = "--strict" in flags

    if "--help" in flags or "-h" in flags:
        print(__doc__)
        return 0

    if args:
        archivos = [os.path.abspath(a) for a in args]
    else:
        archivos = sorted(os.path.join(POSTS, f) for f in os.listdir(POSTS)
                          if f.endswith(".md") and f not in IGNORAR)

    errores: list[tuple] = []
    avisos: list[str] = []
    for a in archivos:
        if os.path.exists(a):
            revisar(a, estricto, errores, avisos)
        else:
            errores.append(("frontmatter", f"{a}: no existe"))

    if "--baseline" in flags:
        with open(BASELINE, "w", encoding="utf-8") as fh:
            fh.write("# Defectos ya conocidos: <archivo>|<tipo>. Se vacía a medida que se corrigen.\n")
            for c in sorted({clave(e) for e in errores}):
                fh.write(c + "\n")
        print(f"baseline reescrito con {len({clave(e) for e in errores})} entradas")
        return 0

    base = cargar_baseline()
    conocidos = [e for e in errores if clave(e) in base]
    nuevos = [e for e in errores if clave(e) not in base] if not estricto else errores

    print(f"posts revisados: {len(archivos)} ({'estricto' if estricto else 'normal'})")
    if avisos:
        print(f"\navisos ({len(avisos)}):")
        for a in avisos[:10]:
            print("  -", a)
        if len(avisos) > 10:
            print(f"  ... y {len(avisos) - 10} más")
    if conocidos and not estricto:
        vistos = {}
        for e in conocidos:
            f = e[1].split(":")[0]
            vistos[f] = vistos.get(f, 0) + 1
        print(f"\nbloqueantes ya conocidos, en baseline ({len(conocidos)}):")
        for f, n in sorted(vistos.items()):
            print(f"  - {f} ({n})")
    if nuevos:
        print(f"\nERRORES BLOQUEANTES ({len(nuevos)}):")
        for _, msg in nuevos:
            print("  -", msg)
        print("\nresultado: PUBLICACIÓN BLOQUEADA")
        return 1
    print("\nresultado: OK, no hay defectos nuevos. Los posts están listos para publicar")
    return 0


if __name__ == "__main__":
    sys.exit(main())
