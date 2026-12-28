"""Komut satırı: python3 -m kural_denetimi {denetle,nft,karsilastir} ..."""
import argparse
import json
import sys
from pathlib import Path

from . import denetle as dn
from .karsilastir import calistir, tablo
from .model import yukle
from .nft import uret


def main() -> int:
    p = argparse.ArgumentParser(prog="kural_denetimi", description="Firewall kural seti denetim aracı")
    alt = p.add_subparsers(dest="komut", required=True)
    a = alt.add_parser("denetle", help="kural setini statik olarak denetle (kritik bulgu varsa --siki ile çıkış kodu 1)")
    a.add_argument("dosya")
    a.add_argument("-o", "--cikti", type=Path)
    a.add_argument("--siki", action="store_true")
    a = alt.add_parser("nft", help="nftables yapılandırması üret")
    a.add_argument("dosya")
    a = alt.add_parser("karsilastir", help="önce/sonra raporlarını üret")
    a.add_argument("-o", "--cikti", type=Path, default=Path("sonuclar"))
    s = p.parse_args()

    if s.komut == "nft":
        print(uret(yukle(s.dosya)), end="")
    elif s.komut == "karsilastir":
        for ad, o, n in calistir(Path("."), s.cikti)["metrik"]:
            print(f"{ad:<55}{o:>6} -> {n}")
    else:
        ks = yukle(s.dosya)
        b = sorted(dn.denetle(ks), key=lambda x: -dn.AGIRLIK[x.onem])
        oz = dn.ozet(b)
        for x in b:
            print(f"{x.onem:<7} {x.denetim} {x.kural:<11} {dn.DENETIMLER[x.denetim]}: {x.ayrinti}")
        print(f"{ks.ad}: {oz['toplam']} bulgu, puan {oz['puan']}, {oz['onem']}")
        if s.cikti:
            s.cikti.mkdir(parents=True, exist_ok=True)
            (s.cikti / "denetim.json").write_text(
                json.dumps({"ozet": oz, "bulgular": dn.sozluk(b)}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
            (s.cikti / "denetim.md").write_text(
                f"# Denetim: {ks.ad}\n\n{oz['toplam']} bulgu, ağırlıklı puan {oz['puan']}\n\n" + tablo(
                    ["Önem", "Denetim", "Kural", "Bulgu", "Ayrıntı", "İlke"],
                    [[x.onem, x.denetim, x.kural, dn.DENETIMLER[x.denetim], x.ayrinti, x.ilke] for x in b]), encoding="utf-8")
        return int(s.siki and oz["onem"]["KRİTİK"] > 0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
