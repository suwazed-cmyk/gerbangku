#!/bin/bash
# =====================================================================
#  Installer Gerbangku
#  Memasang / memperbarui panel dari folder repo ini (panel/server.js dan
#  panel/public/index.html) sebagai layanan systemd "gerbangku".
#
#  Syarat: L2TP/IPsec, WireGuard, dan Node.js sudah terpasang.
#  Cara termudah: jalankan install.sh (memasang semuanya, lalu panel ini).
#
#  Pemakaian (sebagai root):
#    bash install-panel.sh              -> pasang / perbarui panel
#    bash install-panel.sh password     -> ganti password admin panel
#    bash install-panel.sh uninstall    -> hapus panel (akun VPN tetap)
# =====================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PANEL_PORT="8088"
# yes = izinkan L2TP biasa tanpa IPsec (seperti tunnel pada umumnya)
ALLOW_PLAIN_L2TP="yes"
APP_DIR="/opt/gerbangku"
SERVICE="/etc/systemd/system/gerbangku.service"
XL2TPD_CONF="/etc/xl2tpd/xl2tpd.conf"

set -euo pipefail
GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[OK]${NC} $*"; }
warn() { echo -e "${YELLOW}[PERHATIAN]${NC} $*"; }
fail() { echo -e "${RED}[GAGAL]${NC} $*"; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "Jalankan sebagai root"
NODE_BIN="$(command -v node || true)"
[ -n "$NODE_BIN" ] || fail "Node.js tidak ditemukan. Jalankan install.sh (memasang semua komponen)."

# Password admin panel. Tanpa password, panel membuka wizard pemasangan awal di browser
# (password dibuat sendiri oleh pemilik saat panel pertama dibuka).
ask_password() {
  local p1 p2 force="${1:-}"
  # password admin langsung dari variabel ini (tanpa pertanyaan)
  if [ -n "${GERBANGKU_ADMIN_PASSWORD:-}" ]; then
    "$NODE_BIN" "$APP_DIR/server.js" --set-password "$GERBANGKU_ADMIN_PASSWORD"
    return
  fi
  # install.sh atau tanpa terminal: password dibuat lewat wizard di browser
  if [ -z "$force" ] && { [ -n "${GERBANGKU_WIZARD:-}" ] || [ ! -t 0 ]; }; then
    return
  fi
  while true; do
    if [ -n "$force" ]; then read -r -s -p "Password admin panel baru: " p1; echo
    else read -r -s -p "Password admin panel (Enter = buat lewat browser): " p1; echo
      [ -z "$p1" ] && return
    fi
    [ ${#p1} -ge 8 ] || { echo "Minimal 8 karakter, coba lagi."; continue; }
    read -r -s -p "Ulangi password: " p2; echo
    [ "$p1" = "$p2" ] || { echo "Tidak sama, coba lagi."; continue; }
    break
  done
  "$NODE_BIN" "$APP_DIR/server.js" --set-password "$p1"
}

if [ "${1:-}" = "password" ]; then
  [ -f "$APP_DIR/server.js" ] || fail "Panel belum terpasang"
  ask_password force
  systemctl restart gerbangku
  ok "Password admin diganti"
  exit 0
fi

if [ "${1:-}" = "uninstall" ]; then
  systemctl disable --now gerbangku 2>/dev/null || true
  rm -f "$SERVICE"
  systemctl daemon-reload
  rm -rf "$APP_DIR"
  for t in "nat PREROUTING GERBANGKU_PRE" "nat POSTROUTING GERBANGKU_POST" "filter FORWARD GERBANGKU_FWD"; do
    set -- $t
    while iptables -t "$1" -D "$2" -j "$3" 2>/dev/null; do :; done
    iptables -t "$1" -F "$3" 2>/dev/null || true
    iptables -t "$1" -X "$3" 2>/dev/null || true
  done
  warn "Panel dan semua port forwarding dihapus. Akun VPN di /etc/ppp/chap-secrets dan /etc/ppp/ip-up.d/gerbangku-routes tetap ada."
  exit 0
fi

# ---------- Alat yang dibutuhkan ----------
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1
APT_OPT=(-o DPkg::Lock::Timeout=900 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
command -v iptables >/dev/null 2>&1 || apt-get "${APT_OPT[@]}" install -y -qq iptables </dev/null >/dev/null 2>&1 || true
command -v iptables >/dev/null 2>&1 || fail "iptables tidak ditemukan. Pasang dulu: apt install iptables"
if ! command -v ping >/dev/null 2>&1; then
  apt-get "${APT_OPT[@]}" install -y -qq iputils-ping </dev/null >/dev/null 2>&1 && ok "ping terpasang (untuk Tes Koneksi)" || warn "Gagal memasang ping, Tes Koneksi melewati langkah ping"
fi
# certbot + plugin Cloudflare: untuk HTTPS panel (menu Pengaturan > Domain & HTTPS)
if ! command -v certbot >/dev/null 2>&1 || ! dpkg -s python3-certbot-dns-cloudflare >/dev/null 2>&1; then
  echo "Memasang certbot (untuk HTTPS panel)..."
  if apt-get "${APT_OPT[@]}" install -y -qq certbot python3-certbot-dns-cloudflare </dev/null >/dev/null 2>&1 || \
     { apt-get "${APT_OPT[@]}" update -qq </dev/null >/dev/null 2>&1 && apt-get "${APT_OPT[@]}" install -y -qq certbot python3-certbot-dns-cloudflare </dev/null >/dev/null 2>&1; }; then
    ok "certbot terpasang (HTTPS panel siap dipakai)"
  else
    warn "Gagal memasang certbot. Domain Cloudflare tetap bisa dipakai, tetapi HTTPS panel tidak."
  fi
else
  ok "certbot sudah ada"
fi
sysctl -qw net.ipv4.ip_forward=1 || true
grep -qs '^net.ipv4.ip_forward *= *1' /etc/sysctl.conf /etc/sysctl.d/*.conf || echo 'net.ipv4.ip_forward = 1' > /etc/sysctl.d/99-gerbangku.conf
ok "IP forwarding aktif (dibutuhkan port forwarding)"

# ---------- Cek server VPN ----------
[ -f /etc/ppp/chap-secrets ] || warn "/etc/ppp/chap-secrets tidak ada. Pasang VPN dengan install.sh dulu."
[ -f /etc/ipsec.secrets ] || warn "/etc/ipsec.secrets tidak ada. PSK tidak bisa dibaca otomatis."

# ---------- Jaringan VPN ----------
# "local ip" dan "ip range" di /etc/xl2tpd/xl2tpd.conf diatur otomatis oleh panel
# (separuh awal subnet = IP tetap MikroTik, separuh akhir = pool dinamis).
[ -f "$XL2TPD_CONF" ] || warn "$XL2TPD_CONF tidak ditemukan. Pasang VPN dengan install.sh dulu."

# ---------- Izinkan L2TP tanpa IPsec ----------
# vpnsetup.sh (hwdsl2, instalasi lama) memblokir L2TP yang tidak memakai IPsec.
# Aturan ACCEPT ditaruh paling atas agar L2TP biasa bisa masuk.
IPT_RULE="-p udp --dport 1701 -m comment --comment gerbangku-l2tp -j ACCEPT"
persist_rule() {
  local f="$1"
  [ -f "$f" ] || return 0
  grep -q "gerbangku-l2tp" "$f" && return 0
  awk -v rule="-A INPUT $IPT_RULE" '
    /^\*filter/ { infilter=1 }
    infilter && !done && /^-A INPUT / { print rule; done=1 }
    infilter && !done && /^COMMIT/ { print rule; done=1 }
    /^COMMIT/ { infilter=0 }
    { print }
  ' "$f" > "$f.tmp" && cat "$f.tmp" > "$f" && rm -f "$f.tmp"
  ok "Aturan L2TP disimpan permanen di $f"
}
if [ "$ALLOW_PLAIN_L2TP" = "yes" ]; then
  if command -v iptables >/dev/null 2>&1; then
    iptables -C INPUT $IPT_RULE 2>/dev/null || iptables -I INPUT 1 $IPT_RULE
    persist_rule /etc/iptables.rules
    persist_rule /etc/iptables/rules.v4
    ok "Port UDP 1701 dibuka untuk L2TP tanpa IPsec"
  else
    warn "iptables tidak ditemukan, lewati pembukaan port 1701"
  fi
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow 1701/udp >/dev/null && ok "ufw: 1701/udp diizinkan"
  fi
fi

if [ -f /etc/ppp/ip-up.d/add-routes ]; then
  warn "Ditemukan /etc/ppp/ip-up.d/add-routes (script route lama)."
  warn "Panel memakai /etc/ppp/ip-up.d/gerbangku-routes. Hapus script lama jika MikroTik-nya sudah dipindah ke panel:"
  warn "  rm /etc/ppp/ip-up.d/add-routes"
fi

# ---------- Salin aplikasi dari repo ----------
[ -f "$SCRIPT_DIR/panel/server.js" ] && [ -f "$SCRIPT_DIR/panel/public/index.html" ] || fail "Berkas panel tidak ditemukan di $SCRIPT_DIR/panel"
mkdir -p "$APP_DIR/public"
chmod 700 "$APP_DIR"
install -m 600 "$SCRIPT_DIR/panel/server.js" "$APP_DIR/server.js"
install -m 644 "$SCRIPT_DIR/panel/public/index.html" "$APP_DIR/public/index.html"
ok "Aplikasi disalin ke $APP_DIR"

# Script pendukung untuk menu Aplikasi (pemasangan ZeroTier dari panel)
mkdir -p "$APP_DIR/scripts"
rm -f "$APP_DIR/scripts/pasang-ztnet.sh"
for f in ringkasan.sh cek.sh; do
  [ -f "$SCRIPT_DIR/$f" ] && install -m 700 "$SCRIPT_DIR/$f" "$APP_DIR/scripts/$f"
done
ok "Script aplikasi disalin ke $APP_DIR/scripts"
# Folder repo ini dicatat agar panel bisa memperbarui dirinya sendiri (menu Pengaturan → Pembaruan)
if [ -d "$SCRIPT_DIR/.git" ]; then echo "$SCRIPT_DIR" > "$APP_DIR/source-dir"; chmod 600 "$APP_DIR/source-dir"; fi

# ---------- Password admin ----------
if [ ! -f "$APP_DIR/data.json" ] || ! grep -q '"admin"' "$APP_DIR/data.json"; then
  ask_password
else
  ok "Password admin lama dipakai (ganti dengan: bash $0 password)"
fi

# ---------- IPv6 rusak? dahulukan IPv4 ----------
# Banyak VPS diberi alamat IPv6 yang tidak bisa dipakai keluar, sehingga Telegram/Cloudflare gagal
# karena IPv6 dicoba lebih dulu. Bila IPv4 jalan tetapi IPv6 tidak, sistem diatur memakai IPv4 dulu.
if command -v curl >/dev/null 2>&1 && ! grep -qE '^\s*precedence\s+::ffff:0:0/96' /etc/gai.conf 2>/dev/null; then
  if [ "$(curl -4 -s -o /dev/null -m 8 -w '%{http_code}' https://api.cloudflare.com 2>/dev/null)" != "000" ] \
     && [ "$(curl -6 -s -o /dev/null -m 8 -w '%{http_code}' https://api.cloudflare.com 2>/dev/null)" = "000" ] \
     && getent ahostsv6 api.telegram.org >/dev/null 2>&1; then
    printf '\n# Gerbangku: IPv6 VPS tidak bisa keluar, dahulukan IPv4\nprecedence ::ffff:0:0/96  100\n' >> /etc/gai.conf
    ok "IPv6 VPS tidak berfungsi: sistem diatur memakai IPv4 lebih dulu (/etc/gai.conf)"
  fi
fi

# ---------- Service systemd ----------
cat > "$SERVICE" <<EOF
[Unit]
Description=Gerbangku
After=network.target xl2tpd.service

[Service]
Environment=GERBANGKU_PORT=${PANEL_PORT}
ExecStartPre=-/bin/sh -c '[ "${ALLOW_PLAIN_L2TP}" = "yes" ] && command -v iptables >/dev/null && (iptables -C INPUT ${IPT_RULE} 2>/dev/null || iptables -I INPUT 1 ${IPT_RULE}) || true'
ExecStart=${NODE_BIN} ${APP_DIR}/server.js
Restart=always
RestartSec=3
# Saat memori habis (mis. build ZTNET), panel bukan yang dimatikan kernel
OOMScoreAdjust=-600

[Install]
WantedBy=multi-user.target
EOF
# needrestart (apt) tanpa dialog dan tanpa restart otomatis: pemasangan dari panel tidak tertahan/terputus
if [ -d /etc/needrestart ]; then
  mkdir -p /etc/needrestart/conf.d
  cat > /etc/needrestart/conf.d/gerbangku.conf <<'NREOF'
# Ditulis Gerbangku: needrestart (apt) tidak memunculkan dialog dan tidak me-restart layanan otomatis,
# supaya pemasangan dari panel tidak tertahan dialog "Pending kernel upgrade" atau mematikan panel/VPN.
$nrconf{restart} = 'l';
$nrconf{kernelhints} = 0;
$nrconf{ucodehint} = 0;
$nrconf{override_rc}->{qr(^gerbangku\.service$)} = 0;
$nrconf{override_rc}->{qr(^xl2tpd\.service$)} = 0;
$nrconf{override_rc}->{qr(^(strongswan|ipsec)[^.]*\.service$)} = 0;
$nrconf{override_rc}->{qr(^genieacs-[^.]*\.service$)} = 0;
$nrconf{override_rc}->{qr(^addon-[^.]*\.service$)} = 0;
$nrconf{override_rc}->{qr(^gerbangku-job-[^.]*\.service$)} = 0;
$nrconf{override_rc}->{qr(^ztnet\.service$)} = 0;
$nrconf{override_rc}->{qr(^zerotier-one\.service$)} = 0;
$nrconf{override_rc}->{qr(^wg-quick@[^.]*\.service$)} = 0;
$nrconf{override_rc}->{qr(^postgresql[^.]*\.service$)} = 0;
NREOF
fi
systemctl daemon-reload
systemctl enable --now gerbangku >/dev/null 2>&1
systemctl restart gerbangku
sleep 2
systemctl is-active --quiet gerbangku || fail "Panel gagal berjalan. Cek: journalctl -u gerbangku -n 50"

echo
ok "Gerbangku berjalan"
# Panel memakai port 80/443 secara bawaan (bisa diganti di Pengaturan); beri tahu bila port itu dipakai program lain
SP_HTTP="$("$NODE_BIN" -e 'try{console.log(require(process.argv[1]).settings.stdHttp||80)}catch(e){console.log(80)}' "$APP_DIR/data.json" 2>/dev/null)"; SP_HTTP="${SP_HTTP:-80}"
SP_HTTPS="$("$NODE_BIN" -e 'try{console.log(require(process.argv[1]).settings.stdHttps||443)}catch(e){console.log(443)}' "$APP_DIR/data.json" 2>/dev/null)"; SP_HTTPS="${SP_HTTPS:-443}"
for i in 1 2 3; do ss -Hltnp 2>/dev/null | grep -E "[:.]${SP_HTTP}[[:space:]]" | grep -q node && break; sleep 1; done
if ss -Hltnp 2>/dev/null | grep -E "[:.]${SP_HTTP}[[:space:]]" | grep -q node; then
  ok "Panel juga dibuka di port ${SP_HTTP}/${SP_HTTPS}"
else
  WHO80="$(ss -Hltnp 2>/dev/null | grep -E "[:.](${SP_HTTP}|${SP_HTTPS})[[:space:]]" | grep -oP 'users:\(\("\K[^"]+' | sort -u | tr '\n' ' ')"
  if [ -n "$WHO80" ]; then
    warn "Port ${SP_HTTP}/${SP_HTTPS} dipakai: ${WHO80}— panel hanya di port ${PANEL_PORT}. Ganti port di Pengaturan → Umum → Alamat panel"
  fi
fi
SUMMARY="$SCRIPT_DIR/ringkasan.sh"
if [ -f "$SUMMARY" ]; then
  bash "$SUMMARY"
else
  PUBIP="$(hostname -I | awk '{print $1}')"
  HTTPS_DOM="$("$NODE_BIN" -e 'try{const c=require(process.argv[1]).settings.cloudflare;if(c&&c.https)console.log(c.domain)}catch(e){}' "$APP_DIR/data.json" 2>/dev/null)"
  if [ -n "$HTTPS_DOM" ]; then
    echo -e "   Buka di browser: ${GREEN}https://${HTTPS_DOM}:${PANEL_PORT}${NC}"
  else
    echo -e "   Buka di browser: ${GREEN}http://${PUBIP}:${PANEL_PORT}${NC}"
    echo "   (Jika IP di atas bukan IP publik, pakai IP publik VPS Anda)"
  fi
  if ! grep -q '"admin"' "$APP_DIR/data.json" 2>/dev/null; then
    echo -e "   ${YELLOW}Buka alamat di atas untuk membuat password admin (wizard pemasangan awal).${NC}"
  fi
fi
