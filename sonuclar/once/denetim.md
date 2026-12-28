# Denetim: Gevşek kural seti

53 bulgu, ağırlıklı puan 246

| Önem | Denetim | Kural | Bulgu | Ayrıntı | İlke |
|---|---|---|---|---|---|
| KRİTİK | D01 | VARSAYILAN | Varsayılan reddet yok | Hiçbir kurala uymayan trafik kabul ediliyor. | Varsayılan reddet |
| KRİTİK | D06 | E02 | Yönetim portuna yetkisiz bölgeden izin | wan -> yönetim portları: 22 (SSH), 8443 (Firewall arayüzü). | En az yetki |
| KRİTİK | D06 | E03 | Yönetim portuna yetkisiz bölgeden izin | wan -> yönetim portları: 22 (SSH), 23 (Telnet), 3389 (RDP), 8443 (Firewall arayüzü). | En az yetki |
| KRİTİK | D07 | E03 | Riskli servis internete açık | WAN -> 21 (FTP), 23 (Telnet), 139 (NetBIOS), 445 (SMB), 3306 (MySQL/MariaDB), 3389 (RDP), 5432 (PostgreSQL), 6379 (Redis). | En az yetki |
| KRİTİK | D04 | E04 | Gölgelenen kural (sıralama hatası) | Engel kısmen etkisiz: üstteki E01, E02, E03 engellenmek istenen kaynağın trafiğini önce kabul ediyor. | Kural sıralaması |
| KRİTİK | D07 | E05 | Riskli servis internete açık | WAN -> 445 (SMB), 3306 (MySQL/MariaDB). | En az yetki |
| KRİTİK | D02 | E06 | Her şeye izin (any-any) | lan bölgesinden her hedefe, her protokole izin. | En az yetki |
| KRİTİK | D04 | E07 | Gölgelenen kural (sıralama hatası) | Üstteki E06 aynı trafiği önce kabul ettiği için bu kural hiç çalışmaz. | Kural sıralaması |
| KRİTİK | D02 | E11 | Her şeye izin (any-any) | yonetim bölgesinden her hedefe, her protokole izin. | En az yetki |
| KRİTİK | D02 | E12 | Her şeye izin (any-any) | any bölgesinden her hedefe, her protokole izin. | En az yetki |
| KRİTİK | D06 | E12 | Yönetim portuna yetkisiz bölgeden izin | dmz, lan, wan -> yönetim portları: 22 (SSH), 23 (Telnet), 3389 (RDP), 8443 (Firewall arayüzü). | En az yetki |
| KRİTİK | D07 | E12 | Riskli servis internete açık | WAN -> 21 (FTP), 23 (Telnet), 139 (NetBIOS), 445 (SMB), 3306 (MySQL/MariaDB), 3389 (RDP), 5432 (PostgreSQL), 6379 (Redis). | En az yetki |
| KRİTİK | D07 | N3 | Riskli servis internete açık | Port yönlendirme SSH servisini yayınlıyor: WAN:2222 -> 10.10.20.10:22. | En az yetki |
| KRİTİK | D07 | N4 | Riskli servis internete açık | Port yönlendirme FTP servisini yayınlıyor: WAN:21 -> 10.10.20.10:21. | En az yetki |
| KRİTİK | D07 | N5 | Riskli servis internete açık | Port yönlendirme Redis servisini yayınlıyor: WAN:6379 -> 10.10.20.10:6379. | En az yetki |
| KRİTİK | D07 | N6 | Riskli servis internete açık | Port yönlendirme MySQL/MariaDB servisini yayınlıyor: WAN:3306 -> 10.10.10.20:3306. | En az yetki |
| YÜKSEK | D03 | E03 | Gereğinden geniş izin | Kapsam çok geniş: 65535 port. | En az yetki |
| YÜKSEK | D06 | E06 | Yönetim portuna yetkisiz bölgeden izin | lan -> yönetim portları: 22 (SSH), 23 (Telnet), 3389 (RDP), 8443 (Firewall arayüzü). | En az yetki |
| YÜKSEK | D03 | E08 | Gereğinden geniş izin | Kapsam çok geniş: hedef sınırsız. | En az yetki |
| YÜKSEK | D03 | E09 | Gereğinden geniş izin | Kapsam çok geniş: tüm portlar. | En az yetki |
| YÜKSEK | D06 | E09 | Yönetim portuna yetkisiz bölgeden izin | dmz -> yönetim portları: 22 (SSH), 23 (Telnet), 3389 (RDP), 8443 (Firewall arayüzü). | En az yetki |
| ORTA | D01 | VARSAYILAN | Varsayılan reddet yok | Sonda açık ve loglanan bir 'hepsini reddet' kuralı yok. | Varsayılan reddet |
| ORTA | D09 | E01 | Log kapalı | Eşleşen bağlantılar kayda geçmiyor. | Loglama |
| ORTA | D09 | E02 | Log kapalı | Eşleşen bağlantılar kayda geçmiyor. | Loglama |
| ORTA | D09 | E03 | Log kapalı | Eşleşen bağlantılar kayda geçmiyor. | Loglama |
| ORTA | D09 | E04 | Log kapalı | Eşleşen bağlantılar kayda geçmiyor. | Loglama |
| ORTA | D08 | E05 | Açıklama eksik veya standart dışı | Açıklama boş. | Açıklama |
| ORTA | D09 | E05 | Log kapalı | Eşleşen bağlantılar kayda geçmiyor. | Loglama |
| ORTA | D08 | E06 | Açıklama eksik veya standart dışı | Açıklama boş. | Açıklama |
| ORTA | D09 | E07 | Log kapalı | Eşleşen bağlantılar kayda geçmiyor. | Loglama |
| ORTA | D09 | E12 | Log kapalı | Eşleşen bağlantılar kayda geçmiyor. | Loglama |
| ORTA | D08 | N3 | Açıklama eksik veya standart dışı | Açıklama boş. | Açıklama |
| ORTA | D11 | WAN | Sahte kaynak adresi (anti-spoofing) engeli yok | WAN'dan gelen özel IP kaynaklı paketler izinlerden önce engellenmiyor. | Kural sıralaması |
| DÜŞÜK | D08 | E01 | Açıklama eksik veya standart dışı | "web": amaç, sahip veya gözden geçirme tarihi eksik. | Açıklama |
| DÜŞÜK | D08 | E02 | Açıklama eksik veya standart dışı | "uzaktan yönetim": amaç, sahip veya gözden geçirme tarihi eksik. | Açıklama |
| DÜŞÜK | D08 | E03 | Açıklama eksik veya standart dışı | "geçici, sonra daralt": amaç, sahip veya gözden geçirme tarihi eksik. 'Geçici/test' ifadesi var ama bitiş tarihi yok. | Açıklama |
| DÜŞÜK | D08 | E04 | Açıklama eksik veya standart dışı | "kara liste": amaç, sahip veya gözden geçirme tarihi eksik. | Açıklama |
| DÜŞÜK | D09 | E06 | Log kapalı | Eşleşen bağlantılar kayda geçmiyor. | Loglama |
| DÜŞÜK | D08 | E07 | Açıklama eksik veya standart dışı | "dışarı spam/uzak kabuk engeli": amaç, sahip veya gözden geçirme tarihi eksik. | Açıklama |
| DÜŞÜK | D05 | E08 | Gereksiz tekrar | Üstteki E06 aynı trafiği zaten kapsıyor. | Kural sıralaması |
| DÜŞÜK | D08 | E08 | Açıklama eksik veya standart dışı | "dns": amaç, sahip veya gözden geçirme tarihi eksik. | Açıklama |
| DÜŞÜK | D09 | E08 | Log kapalı | Eşleşen bağlantılar kayda geçmiyor. | Loglama |
| DÜŞÜK | D08 | E09 | Açıklama eksik veya standart dışı | "web db'ye erişsin": amaç, sahip veya gözden geçirme tarihi eksik. | Açıklama |
| DÜŞÜK | D09 | E09 | Log kapalı | Eşleşen bağlantılar kayda geçmiyor. | Loglama |
| DÜŞÜK | D08 | E11 | Açıklama eksik veya standart dışı | "yönetim": amaç, sahip veya gözden geçirme tarihi eksik. | Açıklama |
| DÜŞÜK | D09 | E11 | Log kapalı | Eşleşen bağlantılar kayda geçmiyor. | Loglama |
| DÜŞÜK | D08 | E12 | Açıklama eksik veya standart dışı | "test - silinecek": amaç, sahip veya gözden geçirme tarihi eksik. 'Geçici/test' ifadesi var ama bitiş tarihi yok. | Açıklama |
| DÜŞÜK | D10 | E10 | Devre dışı kural birikmiş | Devre dışı kural sette duruyor; yanlışlıkla açılabilir. | Kural hijyeni |
| DÜŞÜK | D08 | N1 | Açıklama eksik veya standart dışı | "web": amaç, sahip veya gözden geçirme tarihi eksik. | Açıklama |
| DÜŞÜK | D08 | N2 | Açıklama eksik veya standart dışı | "web ssl": amaç, sahip veya gözden geçirme tarihi eksik. | Açıklama |
| DÜŞÜK | D08 | N4 | Açıklama eksik veya standart dışı | "ftp": amaç, sahip veya gözden geçirme tarihi eksik. | Açıklama |
| DÜŞÜK | D08 | N5 | Açıklama eksik veya standart dışı | "test": amaç, sahip veya gözden geçirme tarihi eksik. 'Geçici/test' ifadesi var ama bitiş tarihi yok. | Açıklama |
| DÜŞÜK | D08 | N6 | Açıklama eksik veya standart dışı | "geliştirici evden bağlanacak": amaç, sahip veya gözden geçirme tarihi eksik. | Açıklama |
