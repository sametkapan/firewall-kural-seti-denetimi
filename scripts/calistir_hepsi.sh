#!/usr/bin/env bash
# Uçtan uca deney: laboratuvar -> önce -> sonra -> karşılaştırma -> temizlik
set -euo pipefail
cd "$(dirname "$0")/.."
bash lab/kur.sh
trap 'bash lab/kaldir.sh' EXIT
bash scripts/olc.sh once
bash scripts/olc.sh sonra
python3 -m kural_denetimi karsilastir -o sonuclar
