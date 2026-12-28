"""Kural setini nftables yapılandırmasına çevirir.

Her TOML kuralı, sırası korunarak 'kurallar' zincirine yazılır. Zincir hem firewall'ın kendisine gelen (input)
hem de üzerinden geçen (forward) trafik için çalışır; pfSense/OPNsense arayüz kurallarıyla aynı davranış.
"""
from __future__ import annotations

from .model import Kural, KuralSeti


def _adres(ks: KuralSeti, yon: str, ad: str) -> str:
    if ad == "any":
        return ""
    ters, ad = ad.startswith("!"), ad.removeprefix("!")
    return f"ip {yon} {'!= ' if ters else ''}{{ {', '.join(map(str, ks.aglar(ad)))} }} "


def _eslesme(ks: KuralSeti, k: Kural) -> str:
    s = "" if k.bolge == "any" else f'iifname "{ks.bolgeler[k.bolge]}" '
    s += _adres(ks, "saddr", k.kaynak) + _adres(ks, "daddr", k.hedef)
    if k.protokol in ("tcp", "udp", "tcp/udp"):
        s += f"meta l4proto {{ {k.protokol.replace('/', ', ')} }} "
        if k.port != "any":
            s += f"th dport {{ {k.port.replace(',', ', ')} }} "
    elif k.protokol == "icmp":
        s += "meta l4proto icmp "
    return s


def uret(ks: KuralSeti) -> str:
    wan, wan_ip = ks.bolgeler["wan"], ks.takma_ad["firewall"][0]
    politika = "accept" if ks.varsayilan == "pass" else "drop"
    s = ["#!/usr/sbin/nft -f", f"# {ks.ad} - kural_denetimi tarafından üretildi, elle düzenlemeyin",
         "flush ruleset", "table inet fw {", "  chain kurallar {"]
    for k in ks.kurallar:
        if not k.aktif:
            s.append(f"    # {k.id} devre dışı: {k.aciklama}")
            continue
        e = _eslesme(ks, k)
        if k.log:
            on_ek = f"FW {k.id} {'IZIN' if k.eylem == 'pass' else 'RED'} "
            # Tarama sırasında log taşmasın diye oran sınırı; karar satırı bundan etkilenmez.
            s.append(f'    {e}limit rate 20/second burst 50 packets log prefix "{on_ek}"')
        s.append(f'    {e}counter {"accept" if k.eylem == "pass" else "drop"} comment "{k.id}"')
    s += ["  }"]
    for kanca in ("input", "forward"):
        s += [f"  chain {kanca} {{", f"    type filter hook {kanca} priority filter; policy {politika};"]
        if kanca == "input":
            s.append('    iifname "lo" accept')
        s += ["    ct state established,related accept", "    ct state invalid drop", "    jump kurallar", "  }"]
    s += ["}", "table ip nat {", "  chain prerouting {", "    type nat hook prerouting priority dstnat;"]
    s += [f'    iifname "{wan}" ip daddr {wan_ip} tcp dport {n.port} dnat to {n.hedef}:{n.hedef_port} comment "{n.id}"'
          for n in ks.nat]
    s += ["  }", "  chain postrouting {", "    type nat hook postrouting priority srcnat;",
          f'    oifname "{wan}" ip saddr 10.10.0.0/16 masquerade', "  }", "}"]
    return "\n".join(s) + "\n"
