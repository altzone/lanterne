#!/usr/bin/env python3
"""Variantes allégées des captures du site : WebP en plusieurs largeurs, PNG de repli.

usage : python3 tools/captures/variantes.py <dossier de travail> site/img

Lit <dossier de travail>/<langue>/<nom>.png (sorties de site.js, échelle 2) et
écrit site/img/<langue>/<nom>-<largeur>.webp, plus un PNG de repli en palette
pour les captures sombres (<nom>-clair : thème clair, WebP seulement).
Les originaux ne sont pas modifiés. Demande Pillow.
"""
import sys
from pathlib import Path
from PIL import Image

src, dst = Path(sys.argv[1]), Path(sys.argv[2])
for lang in ("fr", "en"):
    out = dst / lang
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("*"):
        old.unlink()
    for png in sorted((src / lang).glob("*.png")):
        im = Image.open(png).convert("RGB")
        panneau = "-panneau" in png.stem
        clair = png.stem.endswith("-clair")  # pas de PNG de repli : le repli est la capture sombre
        # Fenêtre entière : 2720 px d'origine. Panneau de fiche : 920 px.
        widths = (460, 920) if panneau else (680, 1360, 2040)
        repli = 920 if panneau else 1360
        for w in widths:
            r = im if w == im.width else im.resize((w, round(im.height * w / im.width)), Image.LANCZOS)
            r.save(out / f"{png.stem}-{w}.webp", "WEBP", quality=80, method=6)
            if w == repli and not clair:
                r.quantize(colors=128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE).save(
                    out / f"{png.stem}-{w}.png", optimize=True)
        print(lang, png.stem, im.size)
