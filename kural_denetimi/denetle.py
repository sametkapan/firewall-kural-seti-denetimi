"""Kural setini en iyi uygulamalara göre statik olarak denetler (trafik göndermeden)."""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass

from .model import TUM_ADRES, TUM_PORT, Kural, KuralSeti, birlestir, boyut, kapsar, kesisir

AGIRLIK = {"KRİTİK": 10, "YÜKSEK": 6, "ORTA": 3, "DÜŞÜK": 1}
YONETIM_PORTLARI = {22: "SSH", 23: "Telnet", 3389: "RDP", 8443: "Firewall arayüzü"}
RISKLI_PORTLAR = {21: "FTP", 23: "Telnet", 139: "NetBIOS", 445: "SMB", 3306: "MySQL/MariaDB",
                  3389: "RDP", 5432: "PostgreSQL", 6379: "Redis"}
GECICI = re.compile(r"geçici|test|deneme|silinecek|sonra", re.I)
ACIKLAMA_BICIMI = re.compile(r"^\[[^\]]+\] .+ \| sahip: .+ \| gözden geçirme: \d{4}-\d{2}$")
OZEL = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")

DENETIMLER = {
    "D01": "Varsayılan reddet yok",
    "D02": "Her şeye izin (any-any)",
    "D03": "Gereğinden geniş izin",
    "D04": "Gölgelenen kural (sıralama hatası)",
    "D05": "Gereksiz tekrar",
    "D06": "Yönetim portuna yetkisiz bölgeden izin",
    "D07": "Riskli servis internete açık",
    "D08": "Açıklama eksik veya standart dışı",
    "D09": "Log kapalı",
    "D10": "Devre dışı kural birikmiş",
    "D11": "Sahte kaynak adresi (anti-spoofing) engeli yok",
}


@dataclass
class Bulgu:
    denetim: str
    onem: str
    kural: str
    ayrinti: str
    ilke: str


def _portlar(k: Kural, katalog: dict[int, str]) -> list[str]:
    if not k.proto & {"tcp"}:
        return []
    return [f"{p} ({ad})" for p, ad in katalog.items() if kapsar(k.port_ar, ((p, p),))]


def denetle(ks: KuralSeti) -> list[Bulgu]:
    b: list[Bulgu] = []
    aktif = ks.aktif
    ozel = birlestir(a for o in OZEL for a in ks.adres(o))
    ekle = lambda *a: b.append(Bulgu(*a))

    son = aktif[-1] if aktif else None
    herkes = lambda k: (k.bolgeler == set(ks.bolgeler) and k.kaynak_ar == TUM_ADRES and k.hedef_ar == TUM_ADRES
                        and "diger" in k.proto)
    if ks.varsayilan != "block":
        ekle("D01", "KRİTİK", "VARSAYILAN", "Hiçbir kurala uymayan trafik kabul ediliyor.", "Varsayılan reddet")
    if not (son and son.eylem == "block" and herkes(son)):
        ekle("D01", "ORTA", "VARSAYILAN", "Sonda açık ve loglanan bir 'hepsini reddet' kuralı yok.", "Varsayılan reddet")

    for i, k in enumerate(aktif):
        port_var = bool(k.proto & {"tcp", "udp"})
        if k.eylem == "pass":
            if k.hedef_ar == TUM_ADRES and "diger" in k.proto and k.kaynak_ar == TUM_ADRES:
                ekle("D02", "KRİTİK", k.id, f"{k.bolge} bölgesinden her hedefe, her protokole izin.", "En az yetki")
            else:
                neden = []
                if port_var and boyut(k.port_ar) > 1024:
                    neden.append("tüm portlar" if k.port_ar == TUM_PORT else f"{boyut(k.port_ar)} port")
                if k.hedef_ar == TUM_ADRES and "icmp" != k.protokol:
                    neden.append("hedef sınırsız")
                if neden:
                    ekle("D03", "YÜKSEK", k.id, "Kapsam çok geniş: " + ", ".join(neden) + ".", "En az yetki")
            yetkisiz = k.bolgeler - {"yonetim"}
            yonetim = _portlar(k, YONETIM_PORTLARI)
            if yetkisiz and yonetim and kesisir(k.hedef_ar, ozel + ks.adres("firewall")):
                ekle("D06", "KRİTİK" if "wan" in yetkisiz else "YÜKSEK", k.id,
                     f"{', '.join(sorted(yetkisiz))} -> yönetim portları: {', '.join(yonetim)}.", "En az yetki")
            riskli = _portlar(k, RISKLI_PORTLAR)
            if "wan" in k.bolgeler and riskli and kesisir(k.hedef_ar, ozel):
                ekle("D07", "KRİTİK", k.id, f"WAN -> {', '.join(riskli)}.", "En az yetki")

        for once in aktif[:i]:
            if once.kapsar(k):
                if once.eylem != k.eylem:
                    ekle("D04", "KRİTİK" if k.eylem == "block" else "YÜKSEK", k.id,
                         f"Üstteki {once.id} aynı trafiği önce {'kabul ettiği' if once.eylem == 'pass' else 'reddettiği'} "
                         "için bu kural hiç çalışmaz.", "Kural sıralaması")
                else:
                    ekle("D05", "DÜŞÜK", k.id, f"Üstteki {once.id} aynı trafiği zaten kapsıyor.", "Kural sıralaması")
                break
        else:
            # Tam kapsanmasa da belirli bir kaynağı engelleyen kuralın üstünde kesişen izin varsa o trafik kaçar.
            kacak = [o.id for o in aktif[:i] if o.eylem == "pass" and o.kesisir(k)]
            if k.eylem == "block" and k.kaynak_ar != TUM_ADRES and kacak:
                ekle("D04", "KRİTİK", k.id, f"Engel kısmen etkisiz: üstteki {', '.join(kacak)} engellenmek istenen "
                     "kaynağın trafiğini önce kabul ediyor.", "Kural sıralaması")

        _aciklama(k.id, k.aciklama, ekle)
        if not k.log:
            onemli = "wan" in k.bolgeler or k.eylem == "block"
            ekle("D09", "ORTA" if onemli else "DÜŞÜK", k.id, "Eşleşen bağlantılar kayda geçmiyor.", "Loglama")

    for k in ks.kurallar:
        if not k.aktif:
            ekle("D10", "DÜŞÜK", k.id, "Devre dışı kural sette duruyor; yanlışlıkla açılabilir.", "Kural hijyeni")

    for n in ks.nat:
        if n.hedef_port in RISKLI_PORTLAR | YONETIM_PORTLARI:
            ad = (RISKLI_PORTLAR | YONETIM_PORTLARI)[n.hedef_port]
            ekle("D07", "KRİTİK", n.id, f"Port yönlendirme {ad} servisini yayınlıyor: "
                 f"WAN:{n.port} -> {n.hedef}:{n.hedef_port}.", "En az yetki")
        _aciklama(n.id, n.aciklama, ekle)

    def spoof_engeli() -> bool:
        for k in aktif:
            if "wan" not in k.bolgeler:
                continue
            if k.eylem == "pass":
                return False
            if kapsar(k.kaynak_ar, ozel) and k.hedef_ar == TUM_ADRES and "diger" in k.proto:
                return True
        return False
    if not spoof_engeli():
        ekle("D11", "ORTA", "WAN", "WAN'dan gelen özel IP kaynaklı paketler izinlerden önce engellenmiyor.",
             "Kural sıralaması")
    return b


def _aciklama(kimlik: str, metin: str, ekle) -> None:
    if not metin.strip():
        ekle("D08", "ORTA", kimlik, "Açıklama boş.", "Açıklama")
    elif not ACIKLAMA_BICIMI.match(metin):
        ek = " 'Geçici/test' ifadesi var ama bitiş tarihi yok." if GECICI.search(metin) else ""
        ekle("D08", "DÜŞÜK", kimlik, f"\"{metin}\": amaç, sahip veya gözden geçirme tarihi eksik.{ek}", "Açıklama")


def ozet(bulgular: list[Bulgu]) -> dict:
    s = {o: sum(x.onem == o for x in bulgular) for o in AGIRLIK}
    return {"onem": s, "toplam": len(bulgular), "puan": sum(AGIRLIK[o] * n for o, n in s.items()),
            "denetim": {d: sum(x.denetim == d for x in bulgular) for d in DENETIMLER}}


def sozluk(bulgular):
    return [asdict(x) for x in bulgular]
