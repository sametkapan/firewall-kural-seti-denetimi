#!/usr/bin/env bash
# İzole laboratuvar: Linux ağ ad alanları (network namespace) ile 4 bölgeli topoloji.
# Hiçbir arayüz ana makinenin ağına bağlanmaz; trafik okul ağına veya internete çıkamaz.
#
#   WAN 203.0.113.0/24 : fw .1 | saldirgan .66 | karaliste .99 | internet .80 (simüle)
#   LAN 10.10.10.0/24  : fw .1 | dosya .20 (SMB, MariaDB, SSH) | istemci .50
#   DMZ 10.10.20.0/24  : fw .1 | web .10 (HTTP/S, SSH, FTP, Redis) | dns .53
#   OPT 10.10.30.0/24  : fw .1 | yonetici .10
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "root gerekli (sudo)"; exit 1; }
D="$(cd "$(dirname "$0")" && pwd)"
bash "$D/kaldir.sh" 2>/dev/null || true
C=/run/fwlab; mkdir -p $C/{www,redis,mysql,samba,paylasim}
X() { ip netns exec "fwlab-$1" "${@:2}"; }

ip netns add fwlab-sw                       # sanal anahtarlar
for b in wan lan dmz opt; do ip -n fwlab-sw link add br-$b type bridge; ip -n fwlab-sw link set br-$b up; done
bagla() { # makine köprü arayüz ip/maske [varsayılan ağ geçidi]
  ip netns list | grep -qw "fwlab-$1" || { ip netns add "fwlab-$1"; ip -n "fwlab-$1" link set lo up
    X "$1" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 2>/dev/null || true; }
  local u="p$((++N))"
  ip link add "$3" netns "fwlab-$1" type veth peer name "$u" netns fwlab-sw
  ip -n fwlab-sw link set "$u" master "br-$2" up
  ip -n "fwlab-$1" addr add "$4" dev "$3"; ip -n "fwlab-$1" link set "$3" up
  [ -z "${5:-}" ] || ip -n "fwlab-$1" route add default via "$5"
}
N=0
bagla fw wan wan0 203.0.113.1/24;  bagla fw lan lan0 10.10.10.1/24
bagla fw dmz dmz0 10.10.20.1/24;   bagla fw opt opt0 10.10.30.1/24
# rp_filter kapalı: sahte kaynak adresi testinde çekirdeği değil KURALI ölçmek için
X fw sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
for i in wan0 lan0 dmz0 opt0; do X fw sysctl -qw net.ipv4.conf.$i.rp_filter=0; done
bagla saldirgan wan eth0 203.0.113.66/24; bagla karaliste wan eth0 203.0.113.99/24
bagla internet  wan eth0 203.0.113.80/24
bagla dosya lan eth0 10.10.10.20/24 10.10.10.1; bagla istemci lan eth0 10.10.10.50/24 10.10.10.1
bagla web dmz eth0 10.10.20.10/24 10.10.20.1;   bagla dns dmz eth0 10.10.20.53/24 10.10.20.1
bagla yonetici opt eth0 10.10.30.10/24 10.10.30.1
# WAN'daki saldırgan iç ağlara doğrudan rota yazar (aynı segmentteki / kötü niyetli ISS tarafı senaryosu)
for h in saldirgan karaliste; do ip -n fwlab-$h route add 10.10.0.0/16 via 203.0.113.1; done

# --- servisler (yalnızca laboratuvar; anahtar/sertifika her kurulumda yeniden üretilir) ---
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=fwlab" -keyout $C/tls.key -out $C/tls.crt 2>/dev/null
ssh-keygen -q -t ed25519 -N '' -f $C/ssh_host <<<y >/dev/null
mkdir -p /run/sshd
for h in fw web dosya dns; do
  X $h /usr/sbin/sshd -f /dev/null -h $C/ssh_host -o PidFile=$C/sshd-$h.pid -o PasswordAuthentication=no
done
nginx_ac() { # makine başlık listen-satırları
  mkdir -p $C/www/$1; echo "<title>$2</title><h1>$2</h1>" > $C/www/$1/index.html
  cat > $C/nginx-$1.conf <<N
user root; pid $C/nginx-$1.pid; error_log $C/nginx-$1.err;
events {}
http { access_log off; server { $3 ssl_certificate $C/tls.crt; ssl_certificate_key $C/tls.key; root $C/www/$1; } }
N
  X $1 nginx -c $C/nginx-$1.conf
}
nginx_ac web "Kurum Web Sitesi" "listen 80; listen 443 ssl;"
nginx_ac fw "Firewall Yonetim Arayuzu" "listen 8443 ssl;"
# 4444: ters kabuk/komuta sunucusunu temsil eden zararsız dinleyici, 25: dış e-posta sunucusu yerine
nginx_ac internet "Simule Internet" "listen 80; listen 443 ssl; listen 25; listen 4444;"
mkdir -p /var/run/vsftpd/empty
printf 'listen=YES\nanonymous_enable=NO\nlocal_enable=YES\nbackground=YES\nsecure_chroot_dir=/var/run/vsftpd/empty\n' > $C/vsftpd.conf
X web /usr/sbin/vsftpd $C/vsftpd.conf
X web redis-server --bind 0.0.0.0 --port 6379 --protected-mode no --daemonize yes --save '' --dir $C/redis \
  --pidfile $C/redis.pid --logfile $C/redis.log >/dev/null
X internet dnsmasq --conf-file=/dev/null --no-resolv --no-hosts --address=/ornek.test/203.0.113.80 --pid-file=$C/dns-int.pid
X dns dnsmasq --conf-file=/dev/null --no-resolv --no-hosts --address=/kurum.test/10.10.20.10 --server=203.0.113.80 --pid-file=$C/dns.pid
chown -R mysql:mysql $C/mysql
mariadb-install-db --no-defaults --user=mysql --datadir=$C/mysql >/dev/null 2>&1
X dosya mariadbd --no-defaults --user=mysql --datadir=$C/mysql --socket=$C/mysql/s.sock --bind-address=0.0.0.0 \
  --pid-file=$C/mysql/m.pid >$C/mysql.log 2>&1 &
cat > $C/smb.conf <<S
[global]
 server role = standalone server
 lock directory = $C/samba
 state directory = $C/samba
 cache directory = $C/samba
 private dir = $C/samba
 pid directory = $C/samba
 ncalrpc dir = $C/samba/ncalrpc
 log file = $C/samba/log
 disable netbios = yes
 smb ports = 445
[paylasim]
 path = $C/paylasim
S
X dosya smbd -D -s $C/smb.conf
for _ in $(seq 30); do X dosya ss -tln | grep -q :3306 && break; sleep 1; done
# firewall loglarının ad alanı içinden çekirdek günlüğüne düşmesi için
sysctl -qw net.netfilter.nf_log_all_netns=1 2>/dev/null || echo "uyarı: nf_log_all_netns açılamadı, log testi atlanabilir"
echo "Laboratuvar hazır:"; for h in fw web dns dosya internet; do
  printf '  %-9s ' $h; X $h ss -tlnH | awk '{sub(/.*:/,"",$4); print $4}' | sort -nu | paste -sd, ; done
