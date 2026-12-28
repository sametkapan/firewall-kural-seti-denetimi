#!/usr/bin/env bash
# Tek ölçüm turu: kural setini yükle -> nmap -> akış testi -> sahte paket testi -> sayaçlar ve loglar
# Kullanım: sudo scripts/olc.sh once|sonra
set -euo pipefail
cd "$(dirname "$0")/.."
E="$1"; O=sonuclar/$E; H=$O/ham; rm -rf "$O"; mkdir -p "$H"
X() { ip netns exec "fwlab-$1" "${@:2}"; }
date -Is > "$H/tarih.txt"
{ nmap --version | head -1; nft --version; uname -sr; . /etc/os-release; echo "$PRETTY_NAME"; python3 --version
  nginx -v 2>&1; redis-server --version | cut -d' ' -f1-3; mariadbd --version; smbd --version; ssh -V 2>&1; hping3 --version 2>&1 | head -1; } > "$H/surumler.txt"

python3 -m kural_denetimi denetle "kurallar/$E.toml" -o "$O"
python3 -m kural_denetimi nft "kurallar/$E.toml" > "$O/kurallar.nft"
X fw nft -c -f "$O/kurallar.nft" && X fw nft -f "$O/kurallar.nft"
X fw conntrack -F 2>/dev/null || true
dmesg -C 2>/dev/null || true

LOG="$PWD/$H/firewall_log.txt"; : > "$LOG"
log_topla() { dmesg -c 2>/dev/null | grep -E 'FW [ES][0-9]+' | sed 's/MAC=[^ ]* //; s/ *$//' >> "$LOG" || true; }  # tampon taşmadan aşama aşama

T="-n -Pn -sS -p- --min-rate 4000 --max-retries 2 --reason"
echo "[nmap] 1 saldırgan -> firewall WAN IP (servis/sürüm tespitiyle)"
X saldirgan nmap $T -sV -oA "$H/1_wan_firewall" 203.0.113.1 >/dev/null; log_topla
echo "[nmap] 2 saldırgan -> iç ağlar (rota ile)"
X saldirgan nmap $T -oA "$H/2_wan_ic_aglar" 10.10.20.10 10.10.20.53 10.10.10.20 >/dev/null; log_topla
echo "[nmap] 3 ele geçmiş web sunucusu -> LAN ve firewall"
X web nmap $T -oA "$H/3_dmz_lan" 10.10.10.20 10.10.20.1 >/dev/null; log_topla
echo "[nmap] 4 ele geçmiş istemci -> DMZ, firewall, internet"
X istemci nmap $T -oA "$H/4_lan_diger" 10.10.20.10 10.10.20.53 10.10.10.1 203.0.113.80 >/dev/null; log_topla

echo "[akış] politika matrisi"
python3 scripts/akis_testi.py "kurallar/$E.toml" "$O/akis_testi.json" | tee "$O/akis_testi.txt" | tail -1; log_topla

echo "[hping3] WAN'dan LAN kaynaklı sahte SYN paketi -> web sunucusu"
X web timeout 6 tcpdump -nni eth0 'src host 10.10.10.50 and dst port 80' > "$H/sahte_paket.txt" 2>/dev/null & t=$!
sleep 1; X saldirgan hping3 -S -a 10.10.10.50 -p 80 -c 5 -i u200000 10.10.20.10 >/dev/null 2>&1 || true
wait $t || true
echo "$(grep -c 'Flags \[S\]' "$H/sahte_paket.txt" || true)" > "$O/sahte_ulasan.txt"
echo "  web sunucusuna ulaşan sahte paket: $(cat "$O/sahte_ulasan.txt")/5"

X fw nft list ruleset > "$H/nft_sayaclar.txt"
log_topla
echo "  firewall log satırı: $(wc -l < "$H/firewall_log.txt")"
# sudo ile çalıştırıldıysa dosyalar kullanıcının olsun
[ -z "${SUDO_UID:-}" ] || chown -R "$SUDO_UID:$SUDO_GID" sonuclar
