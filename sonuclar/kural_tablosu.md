# Önce / sonra kural tablosu ve gerekçeli değişiklik listesi

*Bu dosya `kurallar/*.toml` dosyalarından üretilir. "Eşleşen paket" sütunu, testler sırasında kurala uyan paket sayısıdır (kurulmuş bağlantıların devam paketleri sayılmaz).*

## Önce

Varsayılan politika: **İZİN**

| # | ID | Eylem | Giriş | Kaynak | Hedef | Protokol | Port | Log | Açıklama | Eşleşen paket |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | E01 | İZİN | wan | any | web_sunucu | tcp | 80,443 | hayır | web | 28 |
| 2 | E02 | İZİN | wan | any | firewall | tcp | 22,8443 | hayır | uzaktan yönetim | 13 |
| 3 | E03 | İZİN | wan | any | dmz_ag | tcp | 1-65535 | hayır | geçici, sonra daralt | 131077 |
| 4 | E04 | **RED** | wan | kara_liste | any | any | any | hayır | kara liste | 0 |
| 5 | E05 | İZİN | wan | any | dosya_sunucu | tcp | 445,3306 | hayır | *(boş)* | 6 |
| 6 | E06 | İZİN | lan | any | any | any | any | hayır | *(boş)* | 262157 |
| 7 | E07 | **RED** | lan | lan_ag | any | tcp | 25,4444 | hayır | dışarı spam/uzak kabuk engeli | 0 |
| 8 | E08 | İZİN | lan | lan_ag | any | udp | 53 | hayır | dns | 0 |
| 9 | E09 | İZİN | dmz | dmz_ag | lan_ag | any | any | hayır | web db'ye erişsin | 65537 |
| 10 | E10 (kapalı) | İZİN | wan | any | dosya_sunucu | tcp | 3389 | hayır | eski rdp | - |
| 11 | E11 | İZİN | yonetim | any | any | any | any | hayır | yönetim | 4 |
| 12 | E12 | İZİN | any | any | any | any | any | hayır | test - silinecek | 196600 |

Port yönlendirme (NAT):

| ID | WAN portu | Hedef | Açıklama |
|---|---|---|---|
| N1 | 80 | 10.10.20.10:80 | web |
| N2 | 443 | 10.10.20.10:443 | web ssl |
| N3 | 2222 | 10.10.20.10:22 | *(boş)* |
| N4 | 21 | 10.10.20.10:21 | ftp |
| N5 | 6379 | 10.10.20.10:6379 | test |
| N6 | 3306 | 10.10.10.20:3306 | geliştirici evden bağlanacak |

## Sonra

Varsayılan politika: **RED**

| # | ID | Eylem | Giriş | Kaynak | Hedef | Protokol | Port | Log | Açıklama | Eşleşen paket |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | S01 | **RED** | wan | kara_liste | any | any | any | evet | [ENGEL] Bilinen kötü kaynaklar, tüm izinlerden önce \| sahip: Güvenlik \| gözden geçirme: 2027-01 | 2 |
| 2 | S02 | **RED** | wan | ic_aglar | any | any | any | evet | [ENGEL] WAN'dan özel IP kaynaklı (sahte) paketler \| sahip: Güvenlik \| gözden geçirme: 2027-06 | 5 |
| 3 | S03 | İZİN | wan | any | web_sunucu | tcp | 80,443 | evet | [YAYIN] İnternetten web sitesine erişim \| sahip: Web \| gözden geçirme: 2027-06 | 126 |
| 4 | S04 | İZİN | yonetim | yonetici_pc | firewall | tcp | 22,8443 | evet | [YÖNETİM] Firewall SSH ve arayüzü, tek yönetici makinesinden \| sahip: Sistem \| gözden geçirme: 2027-03 | 2 |
| 5 | S05 | İZİN | yonetim | yonetici_pc | yonetilen_sunucular | tcp | 22 | evet | [YÖNETİM] Sunuculara SSH \| sahip: Sistem \| gözden geçirme: 2027-03 | 1 |
| 6 | S06 | İZİN | lan | lan_ag | dns_sunucu | tcp/udp | 53 | evet | [ALTYAPI] İstemcilerin DNS sorguları yalnızca kurum DNS'ine \| sahip: Sistem \| gözden geçirme: 2027-06 | 80 |
| 7 | S07 | İZİN | lan | lan_ag | web_sunucu | tcp | 80,443 | evet | [ERİŞİM] İstemcilerden kurum web sitesine \| sahip: Web \| gözden geçirme: 2027-06 | 81 |
| 8 | S08 | İZİN | lan | lan_ag | !ic_aglar | tcp | 80,443 | evet | [ERİŞİM] İstemcilerin internet gezintisi, iç ağlar hariç \| sahip: Sistem \| gözden geçirme: 2027-06 | 81 |
| 9 | S09 | İZİN | dmz | web_sunucu | dosya_sunucu | tcp | 3306 | evet | [UYGULAMA] Web uygulaması -> veritabanı \| sahip: Web \| gözden geçirme: 2027-03 | 28 |
| 10 | S10 | İZİN | dmz | dns_sunucu | !ic_aglar | tcp/udp | 53 | evet | [ALTYAPI] DNS sunucusunun dış sorguları \| sahip: Sistem \| gözden geçirme: 2027-06 | 2 |
| 11 | S11 | İZİN | dmz | web_sunucu | guncelleme_sunucu | tcp | 443 | evet | [BAKIM] Web sunucusunun paket güncellemeleri \| sahip: Sistem \| gözden geçirme: 2027-03 | 1 |
| 12 | S12 | İZİN | yonetim | yonetici_pc | any | icmp | any | evet | [TEŞHİS] Yönetici makinesinden ping \| sahip: Sistem \| gözden geçirme: 2027-06 | 1 |
| 13 | S99 | **RED** | any | any | any | any | any | evet | [VARSAYILAN] Açıkça izin verilmeyen her şey reddedilir \| sahip: Güvenlik \| gözden geçirme: 2027-06 | 1310713 |

Port yönlendirme (NAT):

| ID | WAN portu | Hedef | Açıklama |
|---|---|---|---|
| N1 | 80 | 10.10.20.10:80 | [YAYIN] HTTP -> DMZ web sunucusu \| sahip: Web \| gözden geçirme: 2027-06 |
| N2 | 443 | 10.10.20.10:443 | [YAYIN] HTTPS -> DMZ web sunucusu \| sahip: Web \| gözden geçirme: 2027-06 |

## Gerekçeli değişiklik listesi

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
