#!/usr/bin/env bash
# Gerbangku Lite - hapus dari VPS.
# Menghentikan panel, menghapus aturan port forward, dan mengembalikan konfigurasi L2TP asli.
# Data router (/opt/gerbangku-lite) ikut dihapus.
set -uo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Jalankan sebagai root."; exit 1; }

read -r -p "Hapus Gerbangku Lite beserta semua data router? Ketik HAPUS untuk lanjut: " a
[ "$a" = "HAPUS" ] || { echo "Dibatalkan."; exit 0; }

systemctl disable --now gerbangku-lite 2>/dev/null
rm -f /etc/systemd/system/gerbangku-lite.service
systemctl daemon-reload

# Aturan iptables
iptables -t nat -D PREROUTING -j GKL_PRE 2>/dev/null
iptables -t nat -D POSTROUTING -j GKL_POST 2>/dev/null
iptables -D FORWARD -j GKL_FWD 2>/dev/null
for c in GKL_PRE GKL_POST; do iptables -t nat -F "$c" 2>/dev/null; iptables -t nat -X "$c" 2>/dev/null; done
iptables -F GKL_FWD 2>/dev/null; iptables -X GKL_FWD 2>/dev/null
iptables -t mangle -D FORWARD -j GKL_MSS 2>/dev/null
iptables -t mangle -F GKL_MSS 2>/dev/null; iptables -t mangle -X GKL_MSS 2>/dev/null
iptables -t raw -D PREROUTING -j GKL_BLOCK 2>/dev/null
iptables -t raw -F GKL_BLOCK 2>/dev/null; iptables -t raw -X GKL_BLOCK 2>/dev/null

# fail2ban kembali ke bawaan paket; pengaturan login SSH dari panel dilepas
rm -f /etc/fail2ban/jail.d/gerbangku-lite.local
systemctl restart fail2ban 2>/dev/null
if [ -f /etc/ssh/sshd_config.d/00-gerbangku-lite.conf ]; then
  rm -f /etc/ssh/sshd_config.d/00-gerbangku-lite.conf
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null
  echo "Pengaturan login SSH dari panel dilepas (kembali ke bawaan sshd_config)."
fi

# Konfigurasi L2TP dan Caddy dikembalikan bila ada cadangan aslinya
for f in /etc/xl2tpd/xl2tpd.conf /etc/ppp/chap-secrets; do
  if [ -f "$f.asli" ]; then mv -f "$f.asli" "$f"; elif grep -qs "Gerbangku Lite" "$f"; then : >"$f"; fi
done
systemctl restart xl2tpd 2>/dev/null
# Caddy: hanya situs Gerbangku yang dilepas; aplikasi lain (mis. NOC Monitoring) tetap jalan
rm -f /etc/caddy/sites/gerbangku-lite.caddy
if ls /etc/caddy/sites/*.caddy >/dev/null 2>&1; then
  systemctl reload caddy 2>/dev/null
else
  [ -f /etc/caddy/Caddyfile.asli ] && mv -f /etc/caddy/Caddyfile.asli /etc/caddy/Caddyfile
  systemctl disable --now caddy 2>/dev/null
fi

rm -rf /opt/gerbangku-lite
rm -f /etc/sysctl.d/99-gerbangku-lite.conf
echo "Gerbangku Lite sudah dihapus. Paket xl2tpd, fail2ban, Node.js, dan Caddy tidak dicopot."
