# Kural setini pfSense / OPNsense'e aktarma

Kural seti ürün bağımsız yazıldı; deney ise Linux **nftables** üzerinde yapıldı. Aşağıdaki eşleme aynı tabloyu
pfSense CE veya OPNsense arayüzüne girmek içindir. **Bu adımlar bu projede bir pfSense/OPNsense VM'inde denenmedi**;
menü adları sürüme göre değişebilir.

| Projedeki alan | pfSense / OPNsense karşılığı |
|---|---|
| `[takma_ad]` | Firewall → Aliases (Host veya Network türünde) |
| `[[nat]]` | Firewall → NAT → Port Forward (Interface: WAN, Destination: WAN address) |
| `bolge` | Kuralın yazıldığı arayüz sekmesi (WAN, LAN, DMZ, OPT) |
| `bolge = "any"` | Floating kural yerine: her arayüz sekmesinin sonuna aynı kural |
| `eylem = block` | Block (sessizce düşürür) |
| `hedef = "!ic_aglar"` | Destination: *Invert match* + `ic_aglar` |
| `log`, `aciklama` | Log packets kutusu, Description alanı |

Dikkat edilecek noktalar:

1. Arayüz sekmelerinde kurallar yukarıdan aşağıya okunur ve ilk eşleşen kazanır; sıra `sonra.toml` ile aynı kalmalıdır.
2. NAT filtrelemeden önce uygulanır; WAN kuralının hedefi WAN adresi değil, iç sunucu adresidir. Port yönlendirmede
   otomatik kural oluşturma seçeneği kapatılmalı, yoksa S03 iki kez yazılmış olur.
3. LAN sekmesindeki kurulumla gelen "Default allow LAN to any" kuralları silinmelidir (gevşek setteki E06 ile aynıdır).
4. Yönetim erişimini LAN'dan kaldırmadan önce S04 (OPT) eklenmeli ve denenmelidir; aksi halde arayüze erişim kaybedilir.
   LAN'daki "Anti-Lockout" kuralı da ancak bundan sonra kapatılmalıdır.
5. S02, WAN arayüzündeki "Block private networks" seçeneğiyle aynı işi görür. Laboratuvarda WAN tarafı da özel IP
   kullanıyorsa bu seçenek meşru trafiği keser.
