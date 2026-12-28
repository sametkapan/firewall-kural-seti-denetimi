#!/usr/bin/env python3
"""docs/rapor_sablon.md içindeki @@...@@ alanlarını ölçüm sonuçlarıyla doldurup RAPOR.md yazar."""
import sys
import tomllib
from pathlib import Path

KOK = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KOK))
from kural_denetimi.karsilastir import sayaclar, tablo  # noqa: E402
from kural_denetimi.model import yukle  # noqa: E402

md = (KOK / "sonuclar/karsilastirma.md").read_text(encoding="utf-8")
bolum = lambda ad: md.split(f"## {ad}\n")[1].split("\n## ")[0].strip()


def kurallar(e):
    s = sayaclar(KOK / f"sonuclar/{e}/ham/nft_sayaclar.txt")
    return tablo(["ID", "Eylem", "Giriş", "Kaynak", "Hedef", "Prot. / port", "Açıklama", "Paket"], [
        [k.id, "İZİN" if k.eylem == "pass" else "RED", k.bolge, k.kaynak.replace("_", " "), k.hedef.replace("_", " "),
         k.protokol if k.port == "any" else f"{k.protokol} {k.port.replace(',', ', ')}",
         (k.aciklama.split(" | ")[0] or "(boş)") + ("" if k.aktif else " (devre dışı)"), s.get(k.id, "-")]
        for k in yukle(KOK / f"kurallar/{e}.toml").kurallar]).strip()


log = (KOK / "sonuclar/sonra/ham/firewall_log.txt").read_text().splitlines()
ornek = [next(x for x in log if k in x) for k in ("FW S01", "FW S02", "FW S99 RED IN=wan0", "FW S99 RED IN=dmz0")]
kisalt = lambda x: " ".join(p for p in x.split("] ")[1].split()
                            if not p.startswith(("LEN", "TOS", "PREC", "TTL", "ID=", "WINDOW", "RES", "URGP", "DF")))
d = tomllib.loads((KOK / "kurallar/degisiklikler.toml").read_text(encoding="utf-8"))["degisiklik"]
alan = {"DENETIM": bolum("Denetim bulguları"), "METRIK": bolum("Metrikler"), "NMAP": bolum("nmap: açık portlar"),
        "AKIS": bolum("Akış testi").replace(" ✔", "").replace(" ❌", " (ihlal)").replace("Sonra: karar veren kural", "Kural"),
        "ONCE": kurallar("once"), "SONRA": kurallar("sonra"), "LOG": "\n".join(map(kisalt, ornek)),
        "DEGISIKLIK": tablo(["Eski", "İşlem", "Yeni", "Gerekçe"],
                            [[", ".join(x["eski"]) or "-", x["islem"], ", ".join(x["yeni"]) or "-", x["gerekce"]] for x in d])}
m = (KOK / "docs/rapor_sablon.md").read_text(encoding="utf-8")
for k, v in alan.items():
    m = m.replace(f"@@{k}@@", v.strip())
(KOK / "RAPOR.md").write_text(m, encoding="utf-8")
