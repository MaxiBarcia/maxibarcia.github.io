#!/usr/bin/env python3
"""Migra los posts Jekyll de maxibarcia.github.io a contenido Hugo (Nerdy).

- Lee los .md originales (Chirpy) y escribe el contenido normalizado en
  exampleSite/content/posts/ con front matter Hugo.
- Conserva la URL exacta de cada post (url: /posts/<slug>/ o permalink).
- Convierte los includes Liquid de video a shortcode Hugo {{< video ... >}}.
- Elimina las listas de atributos kramdown ({: .prompt-*} / {: .align-center}).
- Corrige destinos de imagen con espacios (Markdown requiere <...>).
- No toca el cuerpo más allá de eso: HTML crudo, tablas, código y embeds
  quedan tal cual estaban publicados.
"""
from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import sys
import yaml


DEFAULT_POSTS = "_posts"
DEFAULT_OUT = os.path.join("exampleSite", "content", "posts")
DEFAULT_WRITEUPS = os.path.join("exampleSite", "data", "writeups.yaml")


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--posts", default=DEFAULT_POSTS, help="carpeta _posts original")
    ap.add_argument("--out", default=DEFAULT_OUT, help="carpeta destino de posts Hugo")
    ap.add_argument("--writeups", default=DEFAULT_WRITEUPS, help="data/writeups.yaml")
    return ap.parse_args()


def read_writeup_urls(path):
    if not os.path.exists(path):
        return {}
    data = yaml.safe_load(open(path, encoding="utf-8")) or {}
    out = {}
    for item in data.get("items", []):
        url = item.get("url") or ""
        path_only = re.sub(r"^https?://[^/]+", "", url)
        if not path_only.startswith("/"):
            path_only = "/" + path_only
        out[path_only] = item
    return out


def iso_date(value):
    if isinstance(value, dt.datetime):
        return value.date().isoformat()
    if isinstance(value, dt.date):
        return value.isoformat()
    if isinstance(value, str):
        m = re.match(r"^\s*(\d{4})-(\d{1,2})-(\d{1,2})", value)
        if m:
            y, mo, d = map(int, m.groups())
            return dt.date(y, mo, d).isoformat()
    raise ValueError(f"fecha no reconocida: {value!r}")


def clean_text(value):
    if value is None:
        return ""
    s = " ".join(str(value).split())
    # excerpt de Chirpy a veces viene envuelto en comillas simples/dobles
    while len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        s = s[1:-1].strip()
    return s


def parse_liquid_video_args(argtext):
    args = {}
    for m in re.finditer(r"(\w+)=('([^']*)'|\"([^\"]*)\"|(\S+))", argtext):
        key = m.group(1)
        val = m.group(3) if m.group(3) is not None else (m.group(4) if m.group(4) is not None else m.group(5))
        args[key] = val
    return args


def convert_video_include(line):
    m = re.search(r"\{%\s*include\s+embed/video\.html\s+(.*?)\s*%\}", line)
    if not m:
        return None
    args = parse_liquid_video_args(m.group(1))
    src = args.get("src", "")
    if not src:
        raise ValueError("include video sin src")
    if not src.startswith("/"):
        src = "/" + src
    title = args.get("title", "")
    if '"' in src or '"' in title:
        raise ValueError("comillas dobles en argumentos de video")
    parts = [f'src="{src}"']
    if title != "":
        parts.append(f'title="{title}"')
    for flag in ("autoplay", "loop", "muted"):
        if args.get(flag) == "true":
            parts.append(f'{flag}="true"')
    return "{{< video " + " ".join(parts) + " >}}"


def transform_body(body):
    lines = body.split("\n")
    out = []
    in_fence = False
    fence_marker = None
    video_count = 0
    ial_removed = 0
    img_fixed = 0
    for line in lines:
        fm = re.match(r"^\s*(`{3,}|~{3,})", line)
        if fm:
            marker = fm.group(1)[0] * 3
            if not in_fence:
                in_fence = True
                fence_marker = marker
            elif line.strip().startswith(fence_marker):
                in_fence = False
                fence_marker = None
            out.append(line)
            continue
        if in_fence:
            out.append(line)
            continue
        # IAL de kramdown (línea completa o al final de una línea de imagen/lista)
        if re.match(r"^\s*\{:[^}]*\}\s*$", line):
            ial_removed += 1
            continue
        if "{:" in line:
            stripped = re.sub(r"\s*\{:[^}]*\}\s*$", "", line)
            if stripped != line:
                ial_removed += 1
                line = stripped
                out.append(line)
                continue
        # include liquid de video -> shortcode hugo
        if "{%" in line and "embed/video.html" in line:
            newline = convert_video_include(line)
            if newline is not None:
                video_count += 1
                out.append(newline)
                continue
        # imagen con espacios sin envolver en <...>
        m_img = re.match(r"^(\s*!\[[^\]]*\]\()(/assets/img/[^)\n]*\s[^)\n]*)(\)\s*)$", line)
        if m_img and not m_img.group(2).startswith("<"):
            line = m_img.group(1) + "<" + m_img.group(2).strip() + ">" + m_img.group(3)
            img_fixed += 1
        out.append(line)
    body = "\n".join(out)
    if body.endswith("\n") is False:
        body += "\n"
    return body, video_count, ial_removed, img_fixed


def main():
    args = parse_args()
    root = os.getcwd()
    posts_dir = os.path.join(root, args.posts)
    out_dir = os.path.join(root, args.out)
    writeups = read_writeup_urls(os.path.join(root, args.writeups))
    expected_urls = set(writeups.keys())

    os.makedirs(out_dir, exist_ok=True)
    files = sorted(f for f in os.listdir(posts_dir) if f.endswith(".md") and f != "Template-Base.md")
    seen_urls = set()
    totals = {"posts": 0, "videos": 0, "ial": 0, "img_fixed": 0, "no_date": 0, "no_description": 0}
    problems = []

    for fname in files:
        raw = open(os.path.join(posts_dir, fname), "rb").read()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as e:
            problems.append(f"{fname}: UTF-8 inválido: {e}")
            continue
        if text.startswith("\ufeff"):
            problems.append(f"{fname}: BOM")
            text = text.lstrip("\ufeff")
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
        if not m:
            problems.append(f"{fname}: front matter ausente")
            continue
        try:
            fm = yaml.safe_load(m.group(1)) or {}
        except Exception as e:
            problems.append(f"{fname}: YAML inválido: {e}")
            continue
        body = text[m.end():]
        stem = fname[:-3]
        date_prefix = None
        dm = re.match(r"^(\d{4}-\d{2}-\d{2})-(.+)$", stem)
        if dm:
            date_prefix, slug_from_name = dm.group(1), dm.group(2)
        else:
            slug_from_name = stem

        # URL canónica
        permalink = fm.get("permalink")
        if permalink:
            url = "/" + str(permalink).strip("/") + "/"
        else:
            url = f"/posts/{slug_from_name}/"
        if url in seen_urls:
            problems.append(f"{fname}: URL duplicada {url}")
        seen_urls.add(url)
        if expected_urls and url not in expected_urls:
            problems.append(f"{fname}: URL {url} no está en writeups.yaml")

        # fecha: front matter o prefijo del nombre
        fm_date = fm.get("date")
        if fm_date is not None:
            date_s = iso_date(fm_date)
        else:
            date_s = dt.date.fromisoformat(date_prefix).isoformat()
            totals["no_date"] += 1

        item = writeups.get(url, {})
        desc = clean_text(fm.get("description"))
        if not desc:
            desc = clean_text(fm.get("excerpt"))
        if not desc:
            desc = clean_text(item.get("description"))
        if not desc:
            totals["no_description"] += 1

        tags = [str(t) for t in (fm.get("tags") or [])]
        cats = [str(c) for c in (fm.get("categories") or [])]

        image = ""
        if isinstance(fm.get("image"), dict):
            image = fm["image"].get("path") or ""
        if not image and isinstance(fm.get("header"), dict):
            image = fm["header"].get("overlay_image") or ""
        if not image:
            image = fm.get("og_image") or ""
        if image:
            image_path = image if image.startswith("/") else "/" + image
            disk = os.path.join(root, "exampleSite", "static", image_path.lstrip("/").replace("/", os.sep))
            if not os.path.exists(disk):
                print(f"AVISO {fname}: imagen de front matter inexistente, se omite: {image_path}")
                image = ""
            else:
                image = image_path
        else:
            image = ""

        body, nvideo, nial, nimg = transform_body(body)
        totals["videos"] += nvideo
        totals["ial"] += nial
        totals["img_fixed"] += nimg

        new_fm = {
            "title": clean_text(fm.get("title")) or slug_from_name,
            "date": date_s,
            "description": desc,
            "tags": tags,
            "categories": cats,
        }
        if image:
            new_fm["image"] = image
        new_fm["url"] = url

        out = "---\n" + yaml.safe_dump(new_fm, allow_unicode=True, sort_keys=False, width=100000).strip() + "\n---\n\n" + body.lstrip("\n")
        out_path = os.path.join(out_dir, fname)
        with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(out)
        totals["posts"] += 1

    missing = sorted(expected_urls - seen_urls) if expected_urls else []
    print("posts migrados:", totals["posts"])
    print("videos convertidos:", totals["videos"])
    print("IAL eliminados:", totals["ial"])
    print("imagenes con espacios corregidas:", totals["img_fixed"])
    print("sin fecha en fm (fecha tomada del nombre):", totals["no_date"])
    print("sin descripcion:", totals["no_description"])
    if expected_urls:
        print("writeups.yaml urls:", len(expected_urls), "faltan:", len(missing))
        for u in missing:
            print("  FALTA:", u)
    if problems:
        print("PROBLEMAS:", len(problems))
        for p in problems:
            print("  ", p)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
