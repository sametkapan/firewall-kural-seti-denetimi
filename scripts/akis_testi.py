#!/usr/bin/env python3
"""Akış matrisini gerçek trafikle dener; sonucu hem politika hem de aracın öngörüsüyle karşılaştırır.

Kullanım: sudo python3 scripts/akis_testi.py kurallar/sonra.toml sonuclar/sonra/akis_testi.json
"""
import json
import subprocess
import sys
import tomllib
from pathlib import Path

KOK = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KOK))
from kural_denetimi.model import yukle  # noqa: E402

TCP = "import socket,sys;s=socket.create_connection((sys.argv[1],int(sys.argv[2])),2)"
DNS = ("import socket,sys;s=socket.socket(2,2);s.settimeout(2);"
       "s.sendto(bytes.fromhex('123401000001000000000000056f726e656b04746573740000010001'),(sys.argv[1],int(sys.argv[2])));"
       "s.recv(512)")


def dene(a) -> str:
    on = ["ip", "netns", "exec", f"fwlab-{a['makine']}"]
    if a["proto"] == "icmp":
        k = on + ["ping", "-c1", "-W2", a["hedef"]]
    else:
        k = on + [sys.executable, "-c", TCP if a["proto"] == "tcp" else DNS, a["hedef"], str(a["port"])]
    r = subprocess.run(k, capture_output=True, text=True)
    if r.returncode and "refused" in r.stderr:
        return "reddedildi (servis yok)"
    return "block" if r.returncode else "pass"


ks = yukle(sys.argv[1])
sonuc = []
for a in tomllib.loads((KOK / "lab/akislar.toml").read_text(encoding="utf-8"))["akis"]:
    ongoru, kural = ks.karar(a["bolge"], a["kaynak"], a["hedef"], a["proto"], a["port"])
    olculen = dene(a)
    sonuc.append({**a, "ongoru": ongoru, "kural": kural, "olculen": olculen,
                  "uygun": olculen == a["beklenen"], "model_dogru": olculen == ongoru})
    print(f"{a['id']} {a['ad']:<48} beklenen={a['beklenen']:<5} ölçülen={olculen:<5} kural={kural:<10} "
          f"{'UYGUN' if olculen == a['beklenen'] else 'İHLAL'}{'' if olculen == ongoru else '  !! model yanıldı'}")
u, m = sum(x["uygun"] for x in sonuc), sum(x["model_dogru"] for x in sonuc)
print(f"\nPolitikaya uygun: {u}/{len(sonuc)}   Araç öngörüsü = ölçüm: {m}/{len(sonuc)}")
Path(sys.argv[2]).write_text(json.dumps(sonuc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
