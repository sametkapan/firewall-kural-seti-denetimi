# Firewall Kural Seti Tasarımı ve En İyi Uygulamalar

> **Ağ ve Bilgi Güvenliği** dersi projesi — Kastamonu Üniversitesi Bilgisayar Mühendisliği
> Hazırlayan: **Samet Kapan** · Aralık 2026 · 📄 [Proje raporu (PDF)](docs/Proje_Raporu.pdf) · [Rapor (Markdown)](RAPOR.md)

Kasten gevşek bırakılmış bir firewall kural setini denetler, açıklarını nmap ile ölçer, kuralları sıkılaştırır ve
aynı testleri tekrarlayarak farkı gösterir. Her şey dış ağa bağlı olmayan sanal bir laboratuvarda çalışır.

![Topoloji](docs/gorseller/topoloji.png)

## Sonuçlar

| Metrik | Önce | Sonra |
|---|---:|---:|
| İnternetten firewall'da görülen açık port | 8 | **2** (80, 443) |
| İnternetten iç ağlarda görülen açık port | 10 | **2** (80, 443) |
| Ele geçmiş web sunucusunun LAN ve firewall'da gördüğü açık port | 5 | **1** (veritabanı) |
| Engellenen yasak akış | 0/16 | **16/16** |
| Çalışan gerekli akış | 12/12 | **12/12** |
| Kritik denetim bulgusu | 16 | **0** |

**Teslim çıktıları:** [önce/sonra kural tablosu ve gerekçeli değişiklik listesi](sonuclar/kural_tablosu.md) ·
[ölçüm karşılaştırması](sonuclar/karsilastirma.md) · [denetim bulguları](sonuclar/once/denetim.md)

## Çalıştırma

> ⚠️ Gevşek kural seti ve servisler bilerek güvensizdir. Yalnızca bu sanal laboratuvarda kullanın.

Ubuntu 24.04 (VM veya WSL2), Python ≥ 3.11 ve root yetkisi gerekir. Kendi günlük sunucunuzda çalıştırmayın: paketler
kurulurken servisler ana makinede de başlayabilir.

```bash
sudo apt install nmap nftables iproute2 conntrack tcpdump hping3 iputils-ping dnsmasq-base \
     nginx-light openssh-server vsftpd redis-server mariadb-server samba openssl
git clone https://github.com/sametkapan/firewall-kural-seti-denetimi.git
cd firewall-kural-seti-denetimi
sudo bash scripts/calistir_hepsi.sh     # laboratuvarı kurar, önce/sonra ölçer, temizler (~7 dk)
```

Adım adım ve sunum sırasında göstermek için:

```bash
sudo bash lab/kur.sh                                              # laboratuvarı kur
python3 -m kural_denetimi denetle kurallar/once.toml              # hatalı seti denetle
python3 -m kural_denetimi nft kurallar/once.toml > /tmp/once.nft  # nftables'a çevir
sudo ip netns exec fwlab-fw nft -f /tmp/once.nft                  # firewall'a yükle
sudo ip netns exec fwlab-saldirgan nmap -n -Pn -p 21,22,80,443,2222,3306,6379,8443 203.0.113.1
# kurallar/sonra.toml ile son üç adımı tekrarla, sonra:
sudo bash lab/kaldir.sh
```

Testler: `pip install -r requirements-dev.txt && python3 -m pytest -q`

## Denetimler

| Kod | Aradığı sorun | Kod | Aradığı sorun |
|---|---|---|---|
| D01 | Varsayılan reddet yok | D07 | Riskli servis internete açık |
| D02 | Her şeye izin (any-any) | D08 | Açıklama eksik veya standart dışı |
| D03 | Gereğinden geniş izin | D09 | Log kapalı |
| D04 | Gölgelenen kural (sıralama hatası) | D10 | Birikmiş devre dışı kural |
| D05 | Gereksiz tekrar | D11 | Sahte kaynak adresi engeli yok |
| D06 | Yönetim portuna yetkisiz erişim | | |

`denetle --siki` kritik bulgu varsa 1 koduyla çıkar; kural değişikliklerini otomatik kontrol etmek için kullanılabilir.

## Depo yapısı

```
├── kurallar/          # once.toml, sonra.toml, degisiklikler.toml (gerekçeler)
├── kural_denetimi/    # Python paketi: model, denetim, nftables üretimi, karşılaştırma
├── lab/               # laboratuvarı kuran/kaldıran betikler, beklenen akış matrisi
├── scripts/           # ölçüm, akış testi, uçtan uca çalıştırma, rapor üretimi
├── sonuclar/          # gerçek çıktılar: ham nmap, sayaçlar, firewall logları, tablolar
├── tests/             # birim testleri
└── docs/              # PDF rapor, topoloji, pfSense/OPNsense uyarlama notları
```

Deney Linux nftables üzerinde yapıldı. Kural setini pfSense veya OPNsense'e girmek için
[uyarlama notlarına](docs/OPNSENSE_UYARLAMA.md) bakın (bu ürünlerde henüz denenmedi).

## Lisans

[MIT](LICENSE)
