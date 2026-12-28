"""Önce/sonra ölçümlerini birleştirir: metrikler, kural tabloları ve gerekçeli değişiklik listesi."""
from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

from .denetle import DENETIMLER, denetle, ozet
from .model import KuralSeti, yukle

BAKIS = {"1_wan_firewall": "İnternet → firewall WAN IP", "2_wan_ic_aglar": "İnternet → iç ağlar",
         "3_dmz_lan": "Ele geçmiş web sunucusu → LAN, firewall",
         "4_lan_diger": "Ele geçmiş istemci → DMZ, firewall, internet"}
SERVIS = {21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 443: "HTTPS", 445: "SMB", 2222: "SSH",
          3306: "MariaDB", 4444: "komuta", 6379: "Redis", 8443: "firewall arayüzü"}


def acik_portlar(xml: Path) -> dict[str, list[int]]:
    kok = ET.parse(xml).getroot()
    return {h.find("address").get("addr"): sorted(int(p.get("portid")) for p in h.iter("port")
                                                  if p.find("state").get("state") == "open")
            for h in kok.iter("host")}


def _hucre(s) -> str:
    return str(s).replace("|", "\\|")


def tablo(baslik, satirlar) -> str:
    return "\n".join(["| " + " | ".join(baslik) + " |", "|" + "---|" * len(baslik)]
                     + ["| " + " | ".join(map(_hucre, s)) + " |" for s in satirlar]) + "\n"


def sayaclar(yol: Path) -> dict[str, int]:
    return {m[2]: int(m[1]) for m in re.finditer(r'counter packets (\d+) .*comment "(\w+)"', yol.read_text())}


def kural_tablosu(ks: KuralSeti, sayac: dict | None = None) -> str:
    s = []
    for i, k in enumerate(ks.kurallar, 1):
        s.append([i, k.id + ("" if k.aktif else " (kapalı)"), "İZİN" if k.eylem == "pass" else "**RED**", k.bolge,
                  k.kaynak, k.hedef, k.protokol, k.port, "evet" if k.log else "hayır", k.aciklama or "*(boş)*"])
        if sayac is not None:
            s[-1].append(sayac.get(k.id, "-"))
    b = ["#", "ID", "Eylem", "Giriş", "Kaynak", "Hedef", "Protokol", "Port", "Log", "Açıklama"]
    return tablo(b + (["Eşleşen paket"] if sayac is not None else []), s)


def calistir(kok: Path, cikti: Path) -> dict:
    v = {}
    for e in ("once", "sonra"):
        ks = yukle(kok / f"kurallar/{e}.toml")
        d = cikti / e
        akis = json.loads((d / "akis_testi.json").read_text(encoding="utf-8"))
        v[e] = {"ks": ks, "ozet": ozet(denetle(ks)), "akis": akis,
                "nmap": {b: acik_portlar(d / f"ham/{b}.xml") for b in BAKIS},
                "sayac": sayaclar(d / "ham/nft_sayaclar.txt"),
                "sahte": int((d / "sahte_ulasan.txt").read_text())}
    ac = lambda e, b: sum(map(len, v[e]["nmap"][b].values()))
    uygun = lambda e, bek: sum(a["uygun"] for a in v[e]["akis"] if a["beklenen"] == bek)
    n_izin = sum(a["beklenen"] == "pass" for a in v["once"]["akis"])
    n_red = len(v["once"]["akis"]) - n_izin
    metrik = [(f"Açık port: {ad}", ac("once", b), ac("sonra", b)) for b, ad in BAKIS.items()]
    metrik += [("Denetim bulgusu (toplam)", v["once"]["ozet"]["toplam"], v["sonra"]["ozet"]["toplam"]),
               ("Kritik bulgu", v["once"]["ozet"]["onem"]["KRİTİK"], v["sonra"]["ozet"]["onem"]["KRİTİK"]),
               ("Ağırlıklı bulgu puanı", v["once"]["ozet"]["puan"], v["sonra"]["ozet"]["puan"]),
               (f"Engellenen yasak akış (/{n_red})", uygun("once", "block"), uygun("sonra", "block")),
               (f"Çalışan gerekli akış (/{n_izin})", uygun("once", "pass"), uygun("sonra", "pass")),
               ("Web sunucusuna ulaşan sahte paket (/5)", v["once"]["sahte"], v["sonra"]["sahte"])]

    m = ["# Önce / sonra karşılaştırması\n", "*Bu dosya `kural_denetimi karsilastir` tarafından üretilir.*\n",
         "## Metrikler\n", tablo(["Metrik", "Önce", "Sonra"], metrik), "## nmap: açık portlar\n"]
    s = []
    bic = lambda p: ", ".join(f"{x} ({SERVIS.get(x, '?')})" for x in p) or "yok"
    for b, ad in BAKIS.items():
        for h in v["once"]["nmap"][b]:
            s.append([ad, h, bic(v["once"]["nmap"][b][h]), bic(v["sonra"]["nmap"][b].get(h, []))])
    m += [tablo(["Bakış açısı", "Hedef", "Önce", "Sonra"], s), "## Akış testi\n"]
    d = {"pass": "geçti", "block": "engellendi"}
    m += [tablo(["ID", "Akış", "Olması gereken", "Önce", "Sonra", "Sonra: karar veren kural"],
                [[a["id"], a["ad"], d[a["beklenen"]], d.get(a["olculen"], a["olculen"]) + ("" if a["uygun"] else " ❌"),
                  d.get(b["olculen"], b["olculen"]) + (" ✔" if b["uygun"] else " ❌"), b["kural"]]
                 for a, b in zip(v["once"]["akis"], v["sonra"]["akis"])]), "## Denetim bulguları\n"]
    m += [tablo(["Denetim", "Açıklama", "Önce", "Sonra"],
                [[k, ad, v["once"]["ozet"]["denetim"][k], v["sonra"]["ozet"]["denetim"][k]] for k, ad in DENETIMLER.items()])]
    (cikti / "karsilastirma.md").write_text("\n".join(m), encoding="utf-8")

    dg = tomllib.loads((kok / "kurallar/degisiklikler.toml").read_text(encoding="utf-8"))["degisiklik"]
    k = ["# Önce / sonra kural tablosu ve gerekçeli değişiklik listesi\n",
         "*Bu dosya `kurallar/*.toml` dosyalarından üretilir. \"Eşleşen paket\" sütunu, testler sırasında kurala "
         "uyan paket sayısıdır (kurulmuş bağlantıların devam paketleri sayılmaz).*\n"]
    for e, b in (("once", "Önce"), ("sonra", "Sonra")):
        k += [f"## {b}\n",
              f"Varsayılan politika: **{'İZİN' if v[e]['ks'].varsayilan == 'pass' else 'RED'}**\n",
              kural_tablosu(v[e]["ks"], v[e]["sayac"]), "Port yönlendirme (NAT):\n",
              tablo(["ID", "WAN portu", "Hedef", "Açıklama"],
                    [[n.id, n.port, f"{n.hedef}:{n.hedef_port}", n.aciklama or "*(boş)*"] for n in v[e]["ks"].nat])]
    k += ["## Gerekçeli değişiklik listesi\n",
          tablo(["Eski", "İşlem", "Yeni", "Gerekçe"],
                [[", ".join(x["eski"]) or "-", x["islem"], ", ".join(x["yeni"]) or "-", x["gerekce"]] for x in dg])]
    (cikti / "kural_tablosu.md").write_text("\n".join(k), encoding="utf-8")
    (cikti / "metrikler.json").write_text(json.dumps(metrik, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return {"metrik": metrik, "v": v}
