---
title: "Firewall Kural Seti Tasarımı ve En İyi Uygulamalar"
subtitle: "Ağ ve Bilgi Güvenliği Dersi — Proje Raporu"
author: "Samet Kapan — Kastamonu Üniversitesi, Bilgisayar Mühendisliği"
date: "Aralık 2026"
lang: tr
toc-title: "İçindekiler"
---

**Ders sorumlusu:** Ahmet Nusret Özalp\
**Kaynak kod:** <https://github.com/sametkapan/firewall-kural-seti-denetimi>

## Özet

Bu projede kasten gevşek bırakılmış bir firewall kural seti denetlendi, nmap ile açıkları ölçüldü ve kural seti
varsayılan reddet, en az yetki, doğru sıralama, açıklama ve loglama ilkelerine göre yeniden yazıldı. Deney; WAN, LAN,
DMZ ve yönetim bölgelerinden oluşan, dış ağa çıkışı olmayan sanal bir laboratuvarda gerçek servislerle yapıldı.
İnternetten firewall'ın WAN adresinde görülen açık TCP port sayısı **8'den 2'ye** indi; geriye yalnızca web sitesi
(80, 443) kaldı. Politikanın yasakladığı 16 akışın tamamı önce geçiyordu, sonra **16'sı da engellendi**. Gerekli
12 akışın **12'si de çalışmaya devam etti**. Sonuçlar "önce/sonra" kural tablosu ve gerekçeli değişiklik listesi
olarak belgelendi.

**Anahtar kelimeler:** firewall, kural seti denetimi, varsayılan reddet, en az yetki, gölgeleme, nmap, nftables

## 1. Amaç ve kapsam

Firewall kuralları zamanla "geçici", "test" gibi notlarla birikir ve kimse hangisinin gerekli olduğunu bilmez. Projenin
hedefi, hatalı bir örnek kural setini denetleyip iyileştirmektir. Ödevin istedikleri ve karşılıkları:

| Gereklilik | Karşılığı |
|---|---|
| Varsayılan reddet, en az yetki, sıralama, açıklama ve loglama standardı | Bölüm 3 |
| Kasten gevşek yapılandırma | `kurallar/once.toml` (12 kural, 6 yönlendirme) |
| Hatalı kural setinin denetlenmesi | Bölüm 5, `kural_denetimi` aracı |
| nmap ile açıkların bulunup kapatılması | Bölüm 6 |
| "Önce/sonra" kural tablosu | Bölüm 7, `sonuclar/kural_tablosu.md` |
| Gerekçeli değişiklik listesi | Bölüm 8, `kurallar/degisiklikler.toml` |
| İzole ağ, sürüm ve tarih bilgisi, maskeleme | Bölüm 2 |

## 2. Test ortamı ve etik

![Laboratuvar topolojisi](docs/gorseller/topoloji.png)

Topoloji, Linux ağ ad alanlarıyla (network namespace) kuruldu. Her makine ayrı bir ağ yığınına sahiptir ve sanal
anahtarlarla bağlıdır. Hiçbir sanal arayüz ana makinenin ağına bağlı değildir; tarama trafiği okul ağına veya
internete çıkamaz.

| Bileşen | Sürüm / değer |
|---|---|
| İşletim sistemi | Ubuntu 24.04.5 LTS, Linux 6.18 |
| Firewall | nftables 1.0.9 (durum denetimli, NAT ile) |
| Tarama ve doğrulama | Nmap 7.94SVN, hping3 3.0.0-alpha-2, tcpdump |
| Servisler | nginx 1.24.0, OpenSSH 9.6p1, vsftpd 3.0.5, Redis 7.0.15, MariaDB 10.11.14, Samba 4.19.5, dnsmasq |
| Test tarihi | 28 Aralık 2026 |

**Firewall ürünü hakkında not.** Ders yönergesinde firewall VM'i olarak pfSense CE, OPNsense, VyOS ve IPFire
sayılıyor. Bu çalışmada bunların yerine doğrudan nftables kullanıldı; böylece deney tek komutla baştan kurulup
tekrarlanabiliyor. Kural modeli pfSense/OPNsense arayüz kurallarıyla aynı mantıktadır: kural trafiğin girdiği arayüzde
değerlendirilir, ilk eşleşen kazanır, NAT filtrelemeden önce uygulanır. Kural setinin bu ürünlere nasıl girileceği
`docs/OPNSENSE_UYARLAMA.md` dosyasındadır, ancak o adımlar bir pfSense/OPNsense VM'inde denenmemiştir.

**Etik.** Bütün taramalar yalnızca bu sanal ağda yapıldı, zararlı yazılım kullanılmadı. "Komuta sunucusu" (4444/tcp)
yalnızca boş bir web sayfası sunan bir dinleyicidir. 203.0.113.0/24 belgeleme için ayrılmış bir adres
bloğudur; raporda gerçek IP, parola veya lisans bilgisi yoktur, SSH ve TLS anahtarları her kurulumda yeniden üretilir.

## 3. Uygulanan kural standardı

| İlke | Kural setindeki karşılığı |
|---|---|
| Varsayılan reddet | Zincir politikası `drop`; ayrıca sonda her şeyi reddedip loglayan S99 kuralı |
| En az yetki | Her izinde belirli kaynak, belirli hedef, belirli port; `any` yalnızca herkese açık web yayınının kaynağında ve yönetici pinginin hedefinde |
| Kural sıralaması | Önce engeller (kara liste, sahte kaynak), sonra özel izinler, en sonda genel reddet |
| Açıklama | `[AMAÇ] ne/neden | sahip: ... | gözden geçirme: YYYY-AA` biçimi zorunlu |
| Loglama | Bütün kurallarda açık; ön ek kural numarasını ve kararı taşır (`FW S99 RED`) |

Taramalarda logun dolmaması için kural başına saniyede 20 kayıt sınırı kondu. Bu sınır yalnızca log satırını etkiler,
engelleme kararını etkilemez; dolayısıyla log, engellenen her paketi değil temsili bir kısmını içerir.

## 4. Yöntem

1. **Statik denetim:** Kural dosyası trafik göndermeden 11 denetimden (D01–D11) geçirilir.
2. **Ölçüm (önce):** Gevşek set firewall'a yüklenir; nmap, akış testi ve sahte paket testi çalışır.
3. **İyileştirme:** Her eski kural için karar ve gerekçe yazılır, yeni set hazırlanır.
4. **Ölçüm (sonra):** Aynı testler aynı servislere karşı tekrarlanır. Servisler kapatılmaz; değişen tek şey kural
   setidir, böylece fark yalnızca firewall'dan gelir.

nmap dört konumdan, 65.535 TCP portunun tamamı için çalıştırıldı: internetteki saldırgandan firewall'a, aynı
saldırgandan iç ağlara (iç ağ rotasını elle ekleyerek), ele geçmiş web sunucusundan LAN'a ve ele geçmiş istemciden
diğer bölgelere. Son ikisi, firewall'ın yalnızca dışarıya karşı değil bölgeler arasında da görev yaptığını ölçer.

```bash
nmap -n -Pn -sS -p- --min-rate 4000 --max-retries 2 --reason [-sV] <hedef>
```

Akış testi (`lab/akislar.toml`), politikanın "ne çalışmalı, ne çalışmamalı" tanımını 28 gerçek bağlantı denemesiyle
sınar. Port kapatmak tek başına başarı değildir; gerekli işlerin bozulmadığı da gösterilmelidir.

## 5. Denetim bulguları

Gevşek sette **53 bulgu** çıktı: 16 kritik, 5 yüksek, 12 orta, 20 düşük. Tam liste `sonuclar/once/denetim.md` içindedir.

| Denetim | Açıklama | Önce | Sonra |
|---|---|---|---|
| D01 | Varsayılan reddet yok | 2 | 0 |
| D02 | Her şeye izin (any-any) | 3 | 0 |
| D03 | Gereğinden geniş izin | 3 | 0 |
| D04 | Gölgelenen kural (sıralama hatası) | 2 | 0 |
| D05 | Gereksiz tekrar | 1 | 0 |
| D06 | Yönetim portuna yetkisiz bölgeden izin | 5 | 0 |
| D07 | Riskli servis internete açık | 7 | 0 |
| D08 | Açıklama eksik veya standart dışı | 17 | 0 |
| D09 | Log kapalı | 11 | 0 |
| D10 | Devre dışı kural birikmiş | 1 | 0 |
| D11 | Sahte kaynak adresi (anti-spoofing) engeli yok | 1 | 0 |

Öne çıkan iki bulgu sıralama hatasıdır, çünkü ikisi de kural listesine bakınca "var" görünür:

- **E07** (25 ve 4444 çıkış engeli), üstündeki E06 LAN'dan her şeye izin verdiği için hiç çalışmıyor. Sayaç testlerde 0 kaldı.
- **E04** (kara liste), üstündeki E01–E03 izinleri yüzünden kısmen etkisiz. Kara listedeki 203.0.113.99 web sitesine
  bağlanabildi. Bu kısmi gölgelemeyi aracın ilk sürümü yakalamamıştı; akış testindeki B08 ihlali fark ettirdi ve
  denetime eklendi. Statik denetimin gerçek ölçümle desteklenmesi gerektiğini gösteren iyi bir örnektir.

Bulgu sayısının yeni sette 0 olması beklenen bir sonuçtur, çünkü set aynı ölçütlere göre yazıldı. Asıl kanıt, bu
denetimden bağımsız olan nmap ve akış testleridir.

## 6. Ölçüm sonuçları

| Metrik | Önce | Sonra |
|---|---|---|
| Açık port: İnternet → firewall WAN IP | 8 | 2 |
| Açık port: İnternet → iç ağlar | 10 | 2 |
| Açık port: Ele geçmiş web sunucusu → LAN, firewall | 5 | 1 |
| Açık port: Ele geçmiş istemci → DMZ, firewall, internet | 14 | 5 |
| Denetim bulgusu (toplam) | 53 | 0 |
| Kritik bulgu | 16 | 0 |
| Ağırlıklı bulgu puanı | 246 | 0 |
| Engellenen yasak akış (/16) | 0 | 16 |
| Çalışan gerekli akış (/12) | 12 | 12 |
| Web sunucusuna ulaşan sahte paket (/5) | 5 | 0 |

### 6.1. nmap: açık portlar

| Bakış açısı | Hedef | Önce | Sonra |
|---|---|---|---|
| İnternet → firewall WAN IP | 203.0.113.1 | 21 (FTP), 22 (SSH), 80 (HTTP), 443 (HTTPS), 2222 (SSH), 3306 (MariaDB), 6379 (Redis), 8443 (firewall arayüzü) | 80 (HTTP), 443 (HTTPS) |
| İnternet → iç ağlar | 10.10.20.10 | 21 (FTP), 22 (SSH), 80 (HTTP), 443 (HTTPS), 6379 (Redis) | 80 (HTTP), 443 (HTTPS) |
| İnternet → iç ağlar | 10.10.20.53 | 22 (SSH), 53 (DNS) | yok |
| İnternet → iç ağlar | 10.10.10.20 | 22 (SSH), 445 (SMB), 3306 (MariaDB) | yok |
| Ele geçmiş web sunucusu → LAN, firewall | 10.10.10.20 | 22 (SSH), 445 (SMB), 3306 (MariaDB) | 3306 (MariaDB) |
| Ele geçmiş web sunucusu → LAN, firewall | 10.10.20.1 | 22 (SSH), 8443 (firewall arayüzü) | yok |
| Ele geçmiş istemci → DMZ, firewall, internet | 10.10.20.10 | 21 (FTP), 22 (SSH), 80 (HTTP), 443 (HTTPS), 6379 (Redis) | 80 (HTTP), 443 (HTTPS) |
| Ele geçmiş istemci → DMZ, firewall, internet | 10.10.20.53 | 22 (SSH), 53 (DNS) | 53 (DNS) |
| Ele geçmiş istemci → DMZ, firewall, internet | 203.0.113.80 | 25 (SMTP), 53 (DNS), 80 (HTTP), 443 (HTTPS), 4444 (komuta) | 80 (HTTP), 443 (HTTPS) |
| Ele geçmiş istemci → DMZ, firewall, internet | 10.10.10.1 | 22 (SSH), 8443 (firewall arayüzü) | yok |

"Sonra" sütununda kalan her port, bilerek verilmiş bir izne karşılık gelir. Ele geçmiş web sunucusunun veritabanına
(3306) erişimi uygulamanın çalışması için gereklidir ve kalan risk olarak Bölüm 9'da ele alınmıştır.

### 6.2. Akış testi

Önceki sette 12 gerekli akış da 16 yasak akış da geçiyordu; yani firewall fiilen yönlendirici gibi davranıyordu.
Sonraki sette 28 akışın 28'i politikaya uydu. Aracın kural dosyasından yaptığı öngörü de her iki turda 28/28 ölçümle
aynı çıktı.

| ID | Akış | Olması gereken | Önce | Sonra | Kural |
|---|---|---|---|---|---|
| A01 | İnternet -> web sitesi (HTTP) | geçti | geçti | geçti | S03 |
| A02 | İnternet -> web sitesi (HTTPS) | geçti | geçti | geçti | S03 |
| A03 | İstemci -> kurum DNS | geçti | geçti | geçti | S06 |
| A04 | İstemci -> internet HTTPS | geçti | geçti | geçti | S08 |
| A05 | İstemci -> kurum web sitesi | geçti | geçti | geçti | S07 |
| A06 | Web uygulaması -> veritabanı | geçti | geçti | geçti | S09 |
| A07 | Web sunucusu -> güncelleme sunucusu | geçti | geçti | geçti | S11 |
| A08 | DNS sunucusu -> dış DNS | geçti | geçti | geçti | S10 |
| A09 | Yönetici -> firewall arayüzü | geçti | geçti | geçti | S04 |
| A10 | Yönetici -> firewall SSH | geçti | geçti | geçti | S04 |
| A11 | Yönetici -> web sunucusu SSH | geçti | geçti | geçti | S05 |
| A12 | Yönetici -> dosya sunucusu ping | geçti | geçti | geçti | S12 |
| B01 | İnternet -> firewall arayüzü | engellendi | geçti (ihlal) | engellendi | S99 |
| B02 | İnternet -> firewall SSH | engellendi | geçti (ihlal) | engellendi | S99 |
| B03 | İnternet -> web sunucusu SSH (NAT) | engellendi | geçti (ihlal) | engellendi | S99 |
| B04 | İnternet -> FTP (NAT) | engellendi | geçti (ihlal) | engellendi | S99 |
| B05 | İnternet -> Redis (NAT) | engellendi | geçti (ihlal) | engellendi | S99 |
| B06 | İnternet -> veritabanı (NAT) | engellendi | geçti (ihlal) | engellendi | S99 |
| B07 | İnternet -> dosya paylaşımı (rota ile) | engellendi | geçti (ihlal) | engellendi | S99 |
| B08 | Kara listedeki adres -> web sitesi | engellendi | geçti (ihlal) | engellendi | S01 |
| B09 | Ele geçmiş web sunucusu -> dosya paylaşımı | engellendi | geçti (ihlal) | engellendi | S99 |
| B10 | Ele geçmiş web sunucusu -> firewall arayüzü | engellendi | geçti (ihlal) | engellendi | S99 |
| B11 | Ele geçmiş web sunucusu -> komuta sunucusu | engellendi | geçti (ihlal) | engellendi | S99 |
| B12 | Ele geçmiş istemci -> komuta sunucusu | engellendi | geçti (ihlal) | engellendi | S99 |
| B13 | İstemci -> dışarı SMTP (spam) | engellendi | geçti (ihlal) | engellendi | S99 |
| B14 | İstemci -> firewall arayüzü | engellendi | geçti (ihlal) | engellendi | S99 |
| B15 | İstemci -> Redis | engellendi | geçti (ihlal) | engellendi | S99 |
| B16 | İstemci -> kurum dışı DNS | engellendi | geçti (ihlal) | engellendi | S99 |

### 6.3. Sahte kaynak adresi ve log

Saldırgan makineden, kaynağı LAN istemcisi (10.10.10.50) gibi gösterilen 5 SYN paketi gönderildi. Önce 5'i de web
sunucusuna ulaştı, sonra hiçbiri ulaşmadı; S02 sayacı 5 paket gösterdi. Gevşek set hiç log üretmezken yeni sette
engellenen denemeler kural numarasıyla kayda geçti:

```
FW S01 RED IN=wan0 OUT=dmz0 SRC=203.0.113.99 DST=10.10.20.10 PROTO=TCP SPT=57184 DPT=80 SYN
FW S02 RED IN=wan0 OUT=dmz0 SRC=10.10.10.50 DST=10.10.20.10 PROTO=TCP SPT=2870 DPT=80 SYN
FW S99 RED IN=wan0 OUT= SRC=203.0.113.66 DST=203.0.113.1 PROTO=TCP SPT=33985 DPT=7046 SYN
FW S99 RED IN=dmz0 OUT= SRC=10.10.20.10 DST=10.10.20.1 PROTO=TCP SPT=59139 DPT=4394 SYN
```

## 7. Önce / sonra kural tablosu

"Paket", testler sırasında kurala uyan paket sayısıdır (kurulmuş bağlantıların devam paketleri sayılmaz). Tüm sütunlar
ve NAT tabloları `sonuclar/kural_tablosu.md` dosyasındadır.

**Önce** (varsayılan: İZİN; hiçbir kuralda log yok)

| ID | Eylem | Giriş | Kaynak | Hedef | Prot. / port | Açıklama | Paket |
|---|---|---|---|---|---|---|---|
| E01 | İZİN | wan | any | web sunucu | tcp 80, 443 | web | 28 |
| E02 | İZİN | wan | any | firewall | tcp 22, 8443 | uzaktan yönetim | 13 |
| E03 | İZİN | wan | any | dmz ag | tcp 1-65535 | geçici, sonra daralt | 131077 |
| E04 | RED | wan | kara liste | any | any | kara liste | 0 |
| E05 | İZİN | wan | any | dosya sunucu | tcp 445, 3306 | (boş) | 6 |
| E06 | İZİN | lan | any | any | any | (boş) | 262157 |
| E07 | RED | lan | lan ag | any | tcp 25, 4444 | dışarı spam/uzak kabuk engeli | 0 |
| E08 | İZİN | lan | lan ag | any | udp 53 | dns | 0 |
| E09 | İZİN | dmz | dmz ag | lan ag | any | web db'ye erişsin | 65537 |
| E10 | İZİN | wan | any | dosya sunucu | tcp 3389 | eski rdp (devre dışı) | - |
| E11 | İZİN | yonetim | any | any | any | yönetim | 4 |
| E12 | İZİN | any | any | any | any | test - silinecek | 196600 |

Port yönlendirmeleri: 80, 443, 2222→22 (SSH), 21 (FTP), 6379 (Redis), 3306 (LAN'daki MariaDB).

**Sonra** (varsayılan: RED; bütün kurallarda log açık)

| ID | Eylem | Giriş | Kaynak | Hedef | Prot. / port | Açıklama | Paket |
|---|---|---|---|---|---|---|---|
| S01 | RED | wan | kara liste | any | any | [ENGEL] Bilinen kötü kaynaklar, tüm izinlerden önce | 2 |
| S02 | RED | wan | ic aglar | any | any | [ENGEL] WAN'dan özel IP kaynaklı (sahte) paketler | 5 |
| S03 | İZİN | wan | any | web sunucu | tcp 80, 443 | [YAYIN] İnternetten web sitesine erişim | 126 |
| S04 | İZİN | yonetim | yonetici pc | firewall | tcp 22, 8443 | [YÖNETİM] Firewall SSH ve arayüzü, tek yönetici makinesinden | 2 |
| S05 | İZİN | yonetim | yonetici pc | yonetilen sunucular | tcp 22 | [YÖNETİM] Sunuculara SSH | 1 |
| S06 | İZİN | lan | lan ag | dns sunucu | tcp/udp 53 | [ALTYAPI] İstemcilerin DNS sorguları yalnızca kurum DNS'ine | 80 |
| S07 | İZİN | lan | lan ag | web sunucu | tcp 80, 443 | [ERİŞİM] İstemcilerden kurum web sitesine | 81 |
| S08 | İZİN | lan | lan ag | !ic aglar | tcp 80, 443 | [ERİŞİM] İstemcilerin internet gezintisi, iç ağlar hariç | 81 |
| S09 | İZİN | dmz | web sunucu | dosya sunucu | tcp 3306 | [UYGULAMA] Web uygulaması -> veritabanı | 28 |
| S10 | İZİN | dmz | dns sunucu | !ic aglar | tcp/udp 53 | [ALTYAPI] DNS sunucusunun dış sorguları | 2 |
| S11 | İZİN | dmz | web sunucu | guncelleme sunucu | tcp 443 | [BAKIM] Web sunucusunun paket güncellemeleri | 1 |
| S12 | İZİN | yonetim | yonetici pc | any | icmp | [TEŞHİS] Yönetici makinesinden ping | 1 |
| S99 | RED | any | any | any | any | [VARSAYILAN] Açıkça izin verilmeyen her şey reddedilir | 1310713 |

Port yönlendirmeleri: yalnızca 80 ve 443, DMZ web sunucusuna.

## 8. Gerekçeli değişiklik listesi

| Eski | İşlem | Yeni | Gerekçe |
|---|---|---|---|
| VARSAYILAN, E12 | Tersine çevrildi | S99 | Varsayılan izin, unutulan her servisi kendiliğinden açar. E12 "test" kuralı tüm bölgeleri birbirine bağlıyordu. Artık yazılı izni olmayan her şey reddedilip loglanıyor. |
| E01, N1, N2 | Korundu, belgelendi | S03, N1, N2 | Web yayını gerçek bir iş gereksinimi. Kapsam zaten dardı; log, açıklama, sahip ve gözden geçirme tarihi eklendi. |
| E02 | Taşındı | S04 | Yönetim arayüzü internete açıktı ve parola denemesine maruzdu. Erişim yalnızca yönetim bölgesindeki tek makineye verildi. |
| E03, N3, N4, N5 | Kaldırıldı | S05 | "Geçici" kural DMZ'nin bütün TCP portlarını açıyordu; FTP, parolasız Redis ve SSH internetten erişilebilirdi. Yalnızca SSH gereksinimi S05 ile yönetim bölgesinden karşılandı. |
| E04 | Yukarı alındı | S01 | Kural doğruydu ama E01-E03'ün altında kaldığı için kara listedeki adres web sunucusuna erişebiliyordu. İlk sıraya alındı. |
| E05, N6 | Kaldırıldı | - | Veritabanı ve SMB internete açılmamalı. Uzaktan geliştirme gerekiyorsa port açmak yerine VPN kullanılmalı. |
| E06 | Daraltıldı | S06, S07, S08 | LAN'dan her yere izin, ele geçmiş bir istemcinin yönetim arayüzüne ve dışarıdaki komuta sunucusuna ulaşmasını sağlıyordu. Gerçek ihtiyaçlar olan DNS, web sitesi ve gezinti ayrı ayrı tanımlandı. |
| E07 | Gereksizleşti | S99 | E06'nın altında olduğu için hiç çalışmıyordu. Varsayılan reddet 25 ve 4444 dahil tüm diğer çıkışları zaten kapsıyor; kara liste mantığından izin listesi mantığına geçildi. |
| E08 | Daraltıldı | S06 | E06 yüzünden etkisizdi ve herhangi bir DNS sunucusuna izin veriyordu. Hedef kurum DNS sunucusuyla sınırlandı; büyük yanıtlar için TCP 53 eklendi. |
| E09 | Daraltıldı | S09, S10, S11 | Web sunucusu ele geçirilirse tüm LAN açıktı. Tek kaynak, tek hedef, tek port (3306) bırakıldı. DMZ'nin dış DNS ve güncelleme ihtiyacı ayrı kurallara yazıldı. |
| E10 | Silindi | - | Devre dışı eski RDP kuralı yanlışlıkla etkinleştirilirse LAN'ı internete açar. Geçmiş, kural setinde değil sürüm kontrolünde tutulmalı. |
| E11 | Daraltıldı | S04, S05, S12 | Yönetim bölgesindeki her cihaz her yere erişebiliyordu. Erişim tek makineye ve SSH, yönetim arayüzü, ping ile sınırlandı. |
| - | Eklendi | S02 | WAN'dan gelen ve kaynağı özel IP olan paketler ancak sahte olabilir; kaynak adresine güvenen kuralların aldatılmasını önler. |

Listenin eksiksiz olduğu birim testiyle doğrulanır: her eski kural ve yönlendirme listede tam bir kez geçmek, her yeni
kural da en az bir satırda görünmek zorundadır.

## 9. Sınırlılıklar ve öneriler

- **Aynı segment içi trafik firewall'dan geçmez.** Ele geçmiş web sunucusu aynı DMZ'deki DNS sunucusuna ulaşabilir;
  çözüm sunucuları ayrı VLAN'lara koymaktır.
- **İzin verilen portun içi denetlenmez.** 443 üzerinden kurulan bir komuta bağlantısı S08'den geçer. Bunun için
  IDS/IPS veya vekil sunucu gerekir.
- **Gereksiz servisler hâlâ çalışıyor.** FTP ve parolasız Redis artık erişilemez, ama asıl çözüm kapatılmalarıdır;
  firewall ek bir katmandır.
- **UDP yalnızca DNS akışlarıyla** sınandı; nmap UDP taraması yapılmadı. IPv6 laboratuvarda kapalıydı.
- **Tek ürün:** sonuçlar nftables üzerinde alındı; pfSense/OPNsense'te ayrıca doğrulanmalıdır.
- Kurallar açıklamadaki gözden geçirme tarihlerinde incelenmeli, sayacı uzun süre 0 kalan kurallar sorgulanmalıdır.

## 10. Sonuç

Gevşek kural setinde sorun kural eksikliği değil, geniş izinler ve yanlış sıralamaydı: iki engel kuralı yazılıydı ama
biri hiç, diğeri kısmen çalışmıyordu. Yeni set 12 yerine 13 kural içeriyor, buna karşın internetten görünen port sayısını
8'den 2'ye düşürdü ve gerekli hiçbir işi bozmadı. Güvenlik, kural sayısından çok her kuralın ne kadar dar, doğru sırada
ve belgelenmiş olduğuna bağlıdır.

## Kaynaklar

1. K. Scarfone, P. Hoffman, *Guidelines on Firewalls and Firewall Policy*, NIST SP 800-41 Rev. 1, 2009. <https://doi.org/10.6028/NIST.SP.800-41r1>
2. J. Arkko, M. Cotton, L. Vegoda, *IPv4 Address Blocks Reserved for Documentation*, RFC 5737, 2010.
3. P. Ferguson, D. Senie, *Network Ingress Filtering*, RFC 2827 (BCP 38), 2000.
4. G. Lyon, *Nmap Reference Guide*. <https://nmap.org/book/man.html>
5. nftables wiki. <https://wiki.nftables.org>
