import json
import tomllib
from pathlib import Path

import pytest

from kural_denetimi.denetle import denetle, ozet
from kural_denetimi.model import TUM_ADRES, birlestir, kapsar, port_araliklari, tumleyen, yukle
from kural_denetimi.nft import uret

KOK = Path(__file__).resolve().parent.parent
ONCE, SONRA = KOK / "kurallar/once.toml", KOK / "kurallar/sonra.toml"
TABAN = '''
[genel]
ad = "t"
varsayilan = "block"
[bolgeler]
wan = "wan0"
lan = "lan0"
[takma_ad]
firewall = ["203.0.113.1"]
'''


def kur(tmp_path, *kurallar):
    m = TABAN
    for i, k in enumerate(kurallar, 1):
        v = dict(id=f"K{i}", eylem="pass", bolge="wan", kaynak="any", hedef="any", protokol="tcp", port="80",
                 log=True, aciklama="[X] y | sahip: z | gözden geçirme: 2027-01") | k
        m += "[[kural]]\n" + "".join(f"{a} = {json.dumps(b, ensure_ascii=False)}\n" for a, b in v.items())
    (tmp_path / "k.toml").write_text(m, encoding="utf-8")
    return yukle(tmp_path / "k.toml")


def bul(ks, d):
    return {b.kural for b in denetle(ks) if b.denetim == d}


def test_aralik_islemleri():
    assert port_araliklari("443,80,81-90") == ((80, 90), (443, 443))
    assert birlestir([(1, 5), (6, 9)]) == ((1, 9),)
    a = ((10, 20),)
    assert tumleyen(tumleyen(a, TUM_ADRES), TUM_ADRES) == a
    assert kapsar(((1, 100),), ((5, 6), (50, 100))) and not kapsar(((1, 100),), ((99, 101),))
    for hatali in ("70000", "90-80", "abc"):
        with pytest.raises(ValueError):
            port_araliklari(hatali)


def test_tam_golgeleme(tmp_path):
    ks = kur(tmp_path, dict(kaynak="10.0.0.0/8", port="any"), dict(eylem="block", kaynak="10.1.0.0/16", port="25"))
    assert bul(ks, "D04") == {"K2"}


def test_kismi_golgeleme_kara_liste(tmp_path):
    engel = dict(eylem="block", kaynak="198.51.100.9", protokol="any", port="any")
    assert bul(kur(tmp_path, dict(hedef="10.0.0.1"), engel), "D04") == {"K2"}
    assert bul(kur(tmp_path, engel, dict(hedef="10.0.0.1")), "D04") == set()


def test_farkli_bolge_veya_protokol_golgelemez(tmp_path):
    ks = kur(tmp_path, dict(port="any"), dict(bolge="lan", eylem="block"), dict(protokol="udp", port="53", eylem="block"))
    assert bul(ks, "D04") == set()


def test_olumsuzlanmis_hedef(tmp_path):
    ks = kur(tmp_path, dict(bolge="lan", hedef="!10.0.0.0/8"))
    assert ks.karar("lan", "10.1.1.1", "8.8.8.8", "tcp", 80)[0] == "pass"
    assert ks.karar("lan", "10.1.1.1", "10.2.2.2", "tcp", 80) == ("block", "VARSAYILAN")


def test_yinelenen_kimlik_reddedilir(tmp_path):
    with pytest.raises(ValueError):
        kur(tmp_path, dict(id="A"), dict(id="A"))


def test_gevsek_set_her_denetime_takilir():
    assert all(ozet(denetle(yukle(ONCE)))["denetim"].values())


def test_sikilastirilmis_set_temiz():
    assert denetle(yukle(SONRA)) == []


@pytest.mark.parametrize("a", tomllib.loads((KOK / "lab/akislar.toml").read_text(encoding="utf-8"))["akis"],
                         ids=lambda a: a["id"])
def test_yeni_set_politikaya_uyar(a):
    assert yukle(SONRA).karar(a["bolge"], a["kaynak"], a["hedef"], a["proto"], a["port"])[0] == a["beklenen"]


def test_degisiklik_listesi_eksiksiz():
    once, sonra = yukle(ONCE), yukle(SONRA)
    d = tomllib.loads((KOK / "kurallar/degisiklikler.toml").read_text(encoding="utf-8"))["degisiklik"]
    eski = [x for y in d for x in y["eski"]]
    assert sorted(eski) == sorted([k.id for k in once.kurallar] + [n.id for n in once.nat] + ["VARSAYILAN"])
    yeni = {x for y in d for x in y["yeni"]}
    assert yeni == {k.id for k in sonra.kurallar} | {n.id for n in sonra.nat}
    assert all(y["gerekce"] for y in d)


def test_nft_sira_ve_varsayilan():
    m = uret(yukle(SONRA))
    yer = [m.index(f'comment "{k.id}"') for k in yukle(SONRA).kurallar]
    assert yer == sorted(yer) and m.count("policy drop") == 2
    assert "policy accept" in uret(yukle(ONCE)) and 'comment "E10"' not in uret(yukle(ONCE))
