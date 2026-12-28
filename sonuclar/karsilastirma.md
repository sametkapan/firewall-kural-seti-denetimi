# Önce / sonra karşılaştırması

*Bu dosya `kural_denetimi karsilastir` tarafından üretilir.*

## Metrikler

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

## nmap: açık portlar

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

## Akış testi

| ID | Akış | Olması gereken | Önce | Sonra | Sonra: karar veren kural |
|---|---|---|---|---|---|
| A01 | İnternet -> web sitesi (HTTP) | geçti | geçti | geçti ✔ | S03 |
| A02 | İnternet -> web sitesi (HTTPS) | geçti | geçti | geçti ✔ | S03 |
| A03 | İstemci -> kurum DNS | geçti | geçti | geçti ✔ | S06 |
| A04 | İstemci -> internet HTTPS | geçti | geçti | geçti ✔ | S08 |
| A05 | İstemci -> kurum web sitesi | geçti | geçti | geçti ✔ | S07 |
| A06 | Web uygulaması -> veritabanı | geçti | geçti | geçti ✔ | S09 |
| A07 | Web sunucusu -> güncelleme sunucusu | geçti | geçti | geçti ✔ | S11 |
| A08 | DNS sunucusu -> dış DNS | geçti | geçti | geçti ✔ | S10 |
| A09 | Yönetici -> firewall arayüzü | geçti | geçti | geçti ✔ | S04 |
| A10 | Yönetici -> firewall SSH | geçti | geçti | geçti ✔ | S04 |
| A11 | Yönetici -> web sunucusu SSH | geçti | geçti | geçti ✔ | S05 |
| A12 | Yönetici -> dosya sunucusu ping | geçti | geçti | geçti ✔ | S12 |
| B01 | İnternet -> firewall arayüzü | engellendi | geçti ❌ | engellendi ✔ | S99 |
| B02 | İnternet -> firewall SSH | engellendi | geçti ❌ | engellendi ✔ | S99 |
| B03 | İnternet -> web sunucusu SSH (NAT) | engellendi | geçti ❌ | engellendi ✔ | S99 |
| B04 | İnternet -> FTP (NAT) | engellendi | geçti ❌ | engellendi ✔ | S99 |
| B05 | İnternet -> Redis (NAT) | engellendi | geçti ❌ | engellendi ✔ | S99 |
| B06 | İnternet -> veritabanı (NAT) | engellendi | geçti ❌ | engellendi ✔ | S99 |
| B07 | İnternet -> dosya paylaşımı (rota ile) | engellendi | geçti ❌ | engellendi ✔ | S99 |
| B08 | Kara listedeki adres -> web sitesi | engellendi | geçti ❌ | engellendi ✔ | S01 |
| B09 | Ele geçmiş web sunucusu -> dosya paylaşımı | engellendi | geçti ❌ | engellendi ✔ | S99 |
| B10 | Ele geçmiş web sunucusu -> firewall arayüzü | engellendi | geçti ❌ | engellendi ✔ | S99 |
| B11 | Ele geçmiş web sunucusu -> komuta sunucusu | engellendi | geçti ❌ | engellendi ✔ | S99 |
| B12 | Ele geçmiş istemci -> komuta sunucusu | engellendi | geçti ❌ | engellendi ✔ | S99 |
| B13 | İstemci -> dışarı SMTP (spam) | engellendi | geçti ❌ | engellendi ✔ | S99 |
| B14 | İstemci -> firewall arayüzü | engellendi | geçti ❌ | engellendi ✔ | S99 |
| B15 | İstemci -> Redis | engellendi | geçti ❌ | engellendi ✔ | S99 |
| B16 | İstemci -> kurum dışı DNS | engellendi | geçti ❌ | engellendi ✔ | S99 |

## Denetim bulguları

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
