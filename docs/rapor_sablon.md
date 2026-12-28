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

@@DENETIM@@

Öne çıkan iki bulgu sıralama hatasıdır, çünkü ikisi de kural listesine bakınca "var" görünür:

- **E07** (25 ve 4444 çıkış engeli), üstündeki E06 LAN'dan her şeye izin verdiği için hiç çalışmıyor. Sayaç testlerde 0 kaldı.
- **E04** (kara liste), üstündeki E01–E03 izinleri yüzünden kısmen etkisiz. Kara listedeki 203.0.113.99 web sitesine
  bağlanabildi. Bu kısmi gölgelemeyi aracın ilk sürümü yakalamamıştı; akış testindeki B08 ihlali fark ettirdi ve
  denetime eklendi. Statik denetimin gerçek ölçümle desteklenmesi gerektiğini gösteren iyi bir örnektir.

Bulgu sayısının yeni sette 0 olması beklenen bir sonuçtur, çünkü set aynı ölçütlere göre yazıldı. Asıl kanıt, bu
denetimden bağımsız olan nmap ve akış testleridir.

## 6. Ölçüm sonuçları

@@METRIK@@

### 6.1. nmap: açık portlar

@@NMAP@@

"Sonra" sütununda kalan her port, bilerek verilmiş bir izne karşılık gelir. Ele geçmiş web sunucusunun veritabanına
(3306) erişimi uygulamanın çalışması için gereklidir ve kalan risk olarak Bölüm 9'da ele alınmıştır.

### 6.2. Akış testi

Önceki sette 12 gerekli akış da 16 yasak akış da geçiyordu; yani firewall fiilen yönlendirici gibi davranıyordu.
Sonraki sette 28 akışın 28'i politikaya uydu. Aracın kural dosyasından yaptığı öngörü de her iki turda 28/28 ölçümle
aynı çıktı.

@@AKIS@@

### 6.3. Sahte kaynak adresi ve log

Saldırgan makineden, kaynağı LAN istemcisi (10.10.10.50) gibi gösterilen 5 SYN paketi gönderildi. Önce 5'i de web
sunucusuna ulaştı, sonra hiçbiri ulaşmadı; S02 sayacı 5 paket gösterdi. Gevşek set hiç log üretmezken yeni sette
engellenen denemeler kural numarasıyla kayda geçti:

```
@@LOG@@
```

## 7. Önce / sonra kural tablosu

"Paket", testler sırasında kurala uyan paket sayısıdır (kurulmuş bağlantıların devam paketleri sayılmaz). Tüm sütunlar
ve NAT tabloları `sonuclar/kural_tablosu.md` dosyasındadır.

**Önce** (varsayılan: İZİN; hiçbir kuralda log yok)

@@ONCE@@

Port yönlendirmeleri: 80, 443, 2222→22 (SSH), 21 (FTP), 6379 (Redis), 3306 (LAN'daki MariaDB).

**Sonra** (varsayılan: RED; bütün kurallarda log açık)

@@SONRA@@

Port yönlendirmeleri: yalnızca 80 ve 443, DMZ web sunucusuna.

## 8. Gerekçeli değişiklik listesi

@@DEGISIKLIK@@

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
