"""Kural seti modeli.

Adresler ve portlar tamsayı aralıkları olarak tutulur; böylece "A kuralı B'yi tamamen kapsıyor mu?"
sorusu (gölgeleme denetimi) CIDR, port aralığı ve olumsuzlama (!) dahil kesin olarak yanıtlanır.
"""
from __future__ import annotations

import ipaddress
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

Araliklar = tuple[tuple[int, int], ...]
TUM_ADRES: Araliklar = ((0, 2**32 - 1),)
TUM_PORT: Araliklar = ((0, 65535),)


def birlestir(ar) -> Araliklar:
    sonuc: list[list[int]] = []
    for a, b in sorted(ar):
        if a > b:
            raise ValueError(f"ters aralık: {a}-{b}")
        if sonuc and a <= sonuc[-1][1] + 1:
            sonuc[-1][1] = max(sonuc[-1][1], b)
        else:
            sonuc.append([a, b])
    return tuple((a, b) for a, b in sonuc)


def tumleyen(ar: Araliklar, tum: Araliklar) -> Araliklar:
    alt, ust = tum[0]
    sonuc, bas = [], alt
    for a, b in ar:
        if a > bas:
            sonuc.append((bas, a - 1))
        bas = b + 1
    if bas <= ust:
        sonuc.append((bas, ust))
    return tuple(sonuc)


def kapsar(genis: Araliklar, dar: Araliklar) -> bool:
    return all(any(a <= x and y <= b for a, b in genis) for x, y in dar)


def kesisir(p: Araliklar, q: Araliklar) -> bool:
    return any(a <= y and x <= b for a, b in p for x, y in q)


def boyut(ar: Araliklar) -> int:
    return sum(b - a + 1 for a, b in ar)


def port_araliklari(metin) -> Araliklar:
    metin = str(metin)
    if metin == "any":
        return TUM_PORT
    ar = []
    for parca in metin.split(","):
        a, _, b = parca.strip().partition("-")
        a, b = int(a), int(b or a)
        if not (0 <= a <= 65535 and 0 <= b <= 65535):
            raise ValueError(f"geçersiz port: {parca}")
        ar.append((a, b))
    return birlestir(ar)


PROTOKOLLER = {"tcp": {"tcp"}, "udp": {"udp"}, "icmp": {"icmp"}, "tcp/udp": {"tcp", "udp"},
               "any": {"tcp", "udp", "icmp", "diger"}}


@dataclass
class Kural:
    id: str
    eylem: str
    bolge: str
    kaynak: str
    hedef: str
    protokol: str
    port: str
    log: bool
    aciklama: str
    aktif: bool = True
    bolgeler: frozenset = frozenset()
    kaynak_ar: Araliklar = TUM_ADRES
    hedef_ar: Araliklar = TUM_ADRES
    port_ar: Araliklar = TUM_PORT
    proto: frozenset = frozenset()

    def kapsar(self, d: "Kural") -> bool:
        """self, d'nin eşleyebileceği her paketi eşliyor mu?"""
        port_var = d.proto & {"tcp", "udp"}
        return (d.bolgeler <= self.bolgeler and d.proto <= self.proto
                and kapsar(self.kaynak_ar, d.kaynak_ar) and kapsar(self.hedef_ar, d.hedef_ar)
                and (not port_var or kapsar(self.port_ar, d.port_ar)))

    def kesisir(self, d: "Kural") -> bool:
        """İki kuralın birlikte eşlediği en az bir paket var mı?"""
        ortak = self.proto & d.proto
        return bool(self.bolgeler & d.bolgeler and ortak and kesisir(self.kaynak_ar, d.kaynak_ar)
                    and kesisir(self.hedef_ar, d.hedef_ar)
                    and (ortak - {"tcp", "udp"} or kesisir(self.port_ar, d.port_ar)))

    def esler(self, bolge: str, kaynak: int, hedef: int, proto: str, port: int) -> bool:
        return (bolge in self.bolgeler and proto in self.proto
                and kapsar(self.kaynak_ar, ((kaynak, kaynak),)) and kapsar(self.hedef_ar, ((hedef, hedef),))
                and (proto not in ("tcp", "udp") or kapsar(self.port_ar, ((port, port),))))


@dataclass
class Nat:
    id: str
    port: int
    hedef: str
    hedef_port: int
    aciklama: str


@dataclass
class KuralSeti:
    ad: str
    varsayilan: str
    bolgeler: dict[str, str]
    takma_ad: dict[str, list[str]]
    kurallar: list[Kural]
    nat: list[Nat] = field(default_factory=list)

    def aglar(self, ad: str) -> list[ipaddress.IPv4Network]:
        return [ipaddress.IPv4Network(x) for x in self.takma_ad.get(ad, [ad])]

    def adres(self, ad: str) -> Araliklar:
        if ad == "any":
            return TUM_ADRES
        ters, ad = ad.startswith("!"), ad.removeprefix("!")
        ar = birlestir((int(n[0]), int(n[-1])) for n in self.aglar(ad))
        return tumleyen(ar, TUM_ADRES) if ters else ar

    @property
    def aktif(self) -> list[Kural]:
        return [k for k in self.kurallar if k.aktif]

    def karar(self, bolge: str, kaynak: str, hedef: str, proto: str, port: int = 0) -> tuple[str, str]:
        """Paketi NAT + ilk eşleşme mantığıyla değerlendirir: (eylem, kural id)."""
        wan_ip = self.takma_ad["firewall"][0]
        if bolge == "wan" and hedef == wan_ip and proto == "tcp":
            for n in self.nat:
                if n.port == port:
                    hedef, port = n.hedef, n.hedef_port
                    break
        k, h = int(ipaddress.IPv4Address(kaynak)), int(ipaddress.IPv4Address(hedef))
        for r in self.aktif:
            if r.esler(bolge, k, h, proto, port):
                return r.eylem, r.id
        return self.varsayilan, "VARSAYILAN"


def yukle(yol) -> KuralSeti:
    v = tomllib.loads(Path(yol).read_text(encoding="utf-8"))
    ks = KuralSeti(v["genel"]["ad"], v["genel"]["varsayilan"], v["bolgeler"], v["takma_ad"], [],
                   [Nat(**n) for n in v.get("nat", [])])
    if ks.varsayilan not in ("pass", "block"):
        raise ValueError("varsayilan 'pass' veya 'block' olmalı")
    for h in v["kural"]:
        k = Kural(**h)
        if k.eylem not in ("pass", "block"):
            raise ValueError(f"{k.id}: bilinmeyen eylem {k.eylem}")
        k.bolgeler = frozenset(ks.bolgeler) if k.bolge == "any" else frozenset([k.bolge])
        if not k.bolgeler <= set(ks.bolgeler):
            raise ValueError(f"{k.id}: bilinmeyen bölge {k.bolge}")
        k.kaynak_ar, k.hedef_ar = ks.adres(k.kaynak), ks.adres(k.hedef)
        k.port_ar, k.proto = port_araliklari(k.port), frozenset(PROTOKOLLER[k.protokol])
        if k.port != "any" and not k.proto <= {"tcp", "udp"}:
            raise ValueError(f"{k.id}: port yalnızca tcp/udp ile kullanılabilir")
        ks.kurallar.append(k)
    kimlikler = [k.id for k in ks.kurallar] + [n.id for n in ks.nat]
    if len(kimlikler) != len(set(kimlikler)):
        raise ValueError("yinelenen kural/NAT kimliği")
    return ks
