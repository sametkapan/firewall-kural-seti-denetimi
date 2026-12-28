#!/usr/bin/env bash
# Ölçümler + şablon -> RAPOR.md -> docs/Proje_Raporu.pdf  (pandoc + xelatex gerekir)
set -e; cd "$(dirname "$0")/.."
python3 scripts/rapor_uret.py
pandoc RAPOR.md -o docs/Proje_Raporu.pdf --pdf-engine=xelatex --lua-filter=docs/tablo.lua \
  -V mainfont="Liberation Serif" -V sansfont="Liberation Sans" -V monofont="DejaVu Sans Mono" -V monofontoptions="Scale=0.8" \
  -V fontsize=11pt -V geometry:margin=2.2cm -V colorlinks=true -V linkcolor=blue -V urlcolor=blue \
  --toc --toc-depth=2 -H docs/pdf_baslik.tex --highlight-style=tango
