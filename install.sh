#!/usr/bin/env bash
# =====================================================================
#  Gerbangku Lite - pemasang VPS
#  L2TP tanpa IPsec + port forward untuk banyak MikroTik, dengan panel web.
#
#  VPS: Ubuntu 20.04/22.04/24.04 atau Debian 11/12, KVM, x86_64/arm64.
#  Cara pakai (sebagai root, dari folder hasil salinan repo ini):
#      bash install.sh
#
#  Aman dijalankan ulang: panel diperbarui, data router tidak disentuh.
#  Log: /var/log/gerbangku-lite-install.log
# =====================================================================
set -uo pipefail

APP_DIR="/opt/gerbangku-lite"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG="/var/log/gerbangku-lite-install.log"
PANEL_PORT="${GERBANGKU_PORT:-8088}"
NODE_MAJOR="22"
VPN_LOCAL="10.11.255.1"
# Pool xl2tpd hanya titipan: pppd mengganti IP ini dengan IP tetap tiap router dari chap-secrets.
# Ukurannya harus >= jumlah router yang tersambung bersamaan.
VPN_POOL="10.11.254.1-10.11.254.254"

export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
APT=(apt-get -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -y -q)

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m OK\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m !!\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31mGAGAL:\033[0m %s\n' "$*"; echo "Lihat log: $LOG"; exit 1; }
step() { say "$1"; shift; "$@" >>"$LOG" 2>&1 || die "$(tail -5 "$LOG")"; }

[ "$(id -u)" -eq 0 ] || die "Jalankan sebagai root (sudo -i lalu ulangi)."
[ -f "$SRC_DIR/panel/server.js" ] || die "panel/server.js tidak ditemukan di $SRC_DIR. Jalankan dari folder Gerbangku Lite."
mkdir -p "$(dirname "$LOG")"; : >>"$LOG"; chmod 600 "$LOG"
echo "=== $(date '+%F %T') ===" >>"$LOG"

. /etc/os-release 2>/dev/null || true
case "${ID:-}" in ubuntu|debian) ;; *) die "Hanya untuk Ubuntu atau Debian (terdeteksi: ${PRETTY_NAME:-tidak diketahui})." ;; esac
case "$(uname -m)" in x86_64) NARCH=x64 ;; aarch64) NARCH=arm64 ;; *) die "Arsitektur $(uname -m) tidak didukung." ;; esac

# Gerbangku versi penuh memakai xl2tpd dan chap-secrets yang sama: jangan dipasang bersamaan
if [ -f /etc/systemd/system/gerbangku.service ] && [ "${FORCE:-0}" != "1" ]; then
  die "Gerbangku versi penuh terdeteksi di VPS ini. Keduanya memakai L2TP yang sama, jadi tidak bisa dipasang bersamaan.
Hapus Gerbangku versi penuh dulu, atau jalankan ulang dengan FORCE=1 bash install.sh bila yakin."
fi

echo
echo "  Gerbangku Lite: L2TP (tanpa IPsec) + port forward"
echo

# --------------------------------------------------------------- paket
# apt-get update yang tahan mirror bermasalah: bila server paket bawaan VPS tidak bisa dijangkau
# (timeout / 403) sumber paket diganti ke mirror HTTPS resmi, dan di Ubuntu repositori "universe"
# (tempat xl2tpd & fail2ban) dinyalakan bila belum.
apt_update_ok() {
  local out rc=0
  out="$("${APT[@]}" update 2>&1)" || rc=$?
  echo "$out"
  [ $rc -eq 0 ] && ! grep -qE '^(W|E): (Failed to fetch|Some index files failed)' <<<"$out"
}
# Catatan: jangan "apt-cache … | grep -q" karena dengan pipefail grep -q yang berhenti lebih awal
# membuat apt-cache gagal (SIGPIPE) sehingga paket yang ada dianggap tidak ada.
has_pkg() { local o; o="$(apt-cache policy "$1" 2>/dev/null)"; grep -qE 'Candidate: [^(]' <<<"$o"; }
apt_sources() { ls /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources 2>/dev/null; }
switch_mirror() {
  local re url f
  if [ "${ID}" = debian ]; then re='https?://[A-Za-z0-9.-]+/debian(-security)?/?'; url='https://deb.debian.org/debian\1/'
  elif [ "$NARCH" = arm64 ]; then re='https?://[A-Za-z0-9.-]+/ubuntu-ports/?'; url='https://ports.ubuntu.com/ubuntu-ports/'
  else re='https?://[A-Za-z0-9.-]+/ubuntu/?'; url='https://mirrors.edge.kernel.org/ubuntu/'; fi
  for f in $(apt_sources); do
    grep -qE "$re" "$f" || continue
    [ -e "$f.sebelum-gerbangku" ] || cp "$f" "$f.sebelum-gerbangku"
    sed -i -E "s#${re}#${url}#g" "$f"
    echo "Sumber paket di $f diganti ke mirror HTTPS (salinan lama: $f.sebelum-gerbangku)"
  done
}
enable_universe() {
  local f
  [ "${ID}" = ubuntu ] || return 0
  for f in $(apt_sources); do
    case "$f" in
      *.sources) grep -qE '^Components:.*universe' "$f" || sed -i -E '/^Components:/ s/$/ universe/' "$f" ;;
      *) sed -i -E '/^deb .*ubuntu(-ports)?\/? [a-z-]+ .*main/ { / universe/! s/ main/ main universe/ }' "$f" ;;
    esac
  done
  echo "Repositori universe dinyalakan"
}
add_official_sources() {
  local m=https://mirrors.edge.kernel.org/ubuntu/
  [ "$NARCH" = arm64 ] && m=https://ports.ubuntu.com/ubuntu-ports/
  printf '%s\n' "# Ditulis Gerbangku Lite: sumber paket Ubuntu resmi (main + universe)" "Types: deb" "URIs: $m" \
    "Suites: ${VERSION_CODENAME} ${VERSION_CODENAME}-updates ${VERSION_CODENAME}-security" \
    "Components: main restricted universe" "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg" \
    >/etc/apt/sources.list.d/gerbangku-ubuntu.sources
  echo "Sumber paket resmi ditambahkan: /etc/apt/sources.list.d/gerbangku-ubuntu.sources"
}
pkgs() {
  # selesaikan pemasangan paket yang sempat terputus
  dpkg --configure -a || true
  # sumber paket tambahan dari versi installer sebelumnya hanya dibuat ulang bila memang dibutuhkan
  rm -f /etc/apt/sources.list.d/gerbangku-ubuntu.sources
  if ! apt_update_ok; then
    echo "Server paket bawaan VPS bermasalah. Mencoba mirror HTTPS…"
    switch_mirror
    apt_update_ok || true
  fi
  if ! has_pkg xl2tpd || ! has_pkg fail2ban; then
    enable_universe
    apt_update_ok || true
  fi
  if ! has_pkg xl2tpd && [ "${ID}" = ubuntu ] && [ -n "${VERSION_CODENAME:-}" ]; then
    # format sumber paket dari penyedia VPS tidak dikenali: tambahkan sumber resmi lengkap (main + universe)
    add_official_sources
    apt_update_ok || true
  fi
  if ! has_pkg xl2tpd; then
    echo "Paket xl2tpd tetap tidak ditemukan. Sumber paket yang aktif:"
    # shellcheck disable=SC2046
    grep -hvE '^\s*(#|$)' $(apt_sources) 2>/dev/null | head -20
    apt-cache policy xl2tpd 2>&1 | head -5
    echo "Kirim isi log ini ke pembuat panel: tail -40 $LOG"
    return 1
  fi
  # hanya paket yang dibutuhkan (tanpa "recommends"), lalu hapus berkas .deb unduhan agar disk hemat
  "${APT[@]}" install --no-install-recommends ca-certificates curl gnupg xz-utils iptables iproute2 xl2tpd ppp fail2ban python3-systemd
  apt-get clean
}
step "Memasang paket sistem (xl2tpd, ppp, iptables, fail2ban)" pkgs

# --------------------------------------------------------------- fail2ban (SSH)
f2b_config() {
  mkdir -p /etc/fail2ban/jail.d
  # Bawaan MATI: fail2ban terpasang dan berjalan, tetapi jail SSH baru aktif
  # setelah dinyalakan dari panel (Keamanan VPS). File .local ini juga menimpa
  # defaults-debian.conf yang biasanya menyalakan jail sshd.
  if [ ! -f /etc/fail2ban/jail.d/gerbangku-lite.local ]; then
    cat >/etc/fail2ban/jail.d/gerbangku-lite.local <<EOF
# Ditulis Gerbangku Lite. Diatur dari panel: Keamanan VPS.
[sshd]
enabled = false
backend = systemd
maxretry = 5
findtime = 600
bantime = 3600
ignoreip = 127.0.0.1/8 ::1 10.11.255.0/24
EOF
  fi
  systemctl enable fail2ban
  systemctl restart fail2ban
  sleep 2
  fail2ban-client ping
}
step "Memasang fail2ban (SSH, bawaan mati, nyalakan dari panel)" f2b_config

# --------------------------------------------------------------- Node.js
node_ok() { command -v node >/dev/null 2>&1 && [ "$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)" -ge 18 ]; }
node_install() {
  local base="https://nodejs.org/dist/latest-v${NODE_MAJOR}.x" f tmp
  tmp="$(mktemp -d)"
  curl -fsSL -o "$tmp/SHASUMS256.txt" "$base/SHASUMS256.txt"
  f="$(grep -oE "node-v[0-9.]+-linux-${NARCH}\.tar\.xz" "$tmp/SHASUMS256.txt" | head -1)"
  [ -n "$f" ] || { echo "Berkas Node.js untuk ${NARCH} tidak ditemukan"; return 1; }
  curl -fsSL -o "$tmp/$f" "$base/$f"
  (cd "$tmp" && grep " $f\$" SHASUMS256.txt | sha256sum -c -)
  tar -xJf "$tmp/$f" -C /usr/local --strip-components=1 --no-same-owner
  rm -rf "$tmp"
  hash -r
  /usr/local/bin/node -v
}
if node_ok; then ok "Node.js $(node -v) sudah ada"; else step "Memasang Node.js ${NODE_MAJOR} (nodejs.org, dicek SHA256)" node_install; fi
NODE_BIN="$(command -v node)"

# --------------------------------------------------------------- Caddy (HTTPS panel)
caddy_install() {
  curl -fsSL 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --batch --yes --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -fsSL 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' >/etc/apt/sources.list.d/caddy-stable.list
  "${APT[@]}" update
  "${APT[@]}" install caddy
}
if command -v caddy >/dev/null 2>&1; then ok "Caddy sudah ada"; else step "Memasang Caddy (untuk domain + HTTPS panel)" caddy_install; fi
# Situs tiap aplikasi ditulis di /etc/caddy/sites/*.caddy; Caddyfile utama hanya meng-import-nya.
# Dengan begitu Caddy bisa dipakai bersama aplikasi lain di VPS yang sama (mis. NOC Monitoring).
CADDY_IMPORT='import /etc/caddy/sites/*.caddy'
mkdir -p /etc/caddy/sites
if ! grep -qsxF "$CADDY_IMPORT" /etc/caddy/Caddyfile; then
  [ -f /etc/caddy/Caddyfile ] && [ ! -e /etc/caddy/Caddyfile.asli ] && cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.asli
  if grep -qs "Ditulis Gerbangku Lite" /etc/caddy/Caddyfile && grep -qE '^[a-z0-9.-]+ \{' /etc/caddy/Caddyfile; then
    # versi lama: situs panel ada langsung di Caddyfile -> pindahkan
    cp /etc/caddy/Caddyfile /etc/caddy/sites/gerbangku-lite.caddy
  fi
  if [ ! -s /etc/caddy/Caddyfile ] || grep -qs "Gerbangku Lite" /etc/caddy/Caddyfile || grep -qsE '^:80[[:space:]]*\{' /etc/caddy/Caddyfile; then
    printf '%s\n%s\n' "# Situs tiap aplikasi ada di /etc/caddy/sites (Gerbangku Lite, NOC Monitoring, ...)" "$CADDY_IMPORT" >/etc/caddy/Caddyfile
  else
    printf '\n%s\n' "$CADDY_IMPORT" >>/etc/caddy/Caddyfile
  fi
fi
# Situs lama tanpa kompresi: tambahkan "encode zstd gzip" (halaman jauh lebih ringan)
for f in /etc/caddy/sites/gerbangku-lite.caddy /etc/caddy/sites/noc-monitoring.caddy; do
  if [ -f "$f" ] && ! grep -q 'encode ' "$f"; then
    sed -i 's|^\([[:space:]]*\)reverse_proxy |\1encode zstd gzip\n\1reverse_proxy |' "$f"
  fi
done
# Caddy baru dinyalakan saat ada domain. Tanpa situs sama sekali, matikan agar port 80 tidak terbuka.
if ls /etc/caddy/sites/*.caddy >/dev/null 2>&1; then
  systemctl reload-or-restart caddy >>"$LOG" 2>&1 || true
else
  systemctl disable --now caddy >>"$LOG" 2>&1 || true
fi

# --------------------------------------------------------------- jaringan
say "Mengaktifkan IP forwarding"
echo "net.ipv4.ip_forward = 1" >/etc/sysctl.d/99-gerbangku-lite.conf
sysctl -q -p /etc/sysctl.d/99-gerbangku-lite.conf >>"$LOG" 2>&1 || sysctl -q -w net.ipv4.ip_forward=1

l2tp_config() {
  mkdir -p /etc/xl2tpd /etc/ppp
  # jaringan VPN yang sudah diganti dari panel tetap dipakai saat install.sh dijalankan ulang
  local net
  net="$("$NODE_BIN" -p "try{require('$APP_DIR/data.json').settings.vpnNet||''}catch(e){''}" 2>/dev/null)"
  if [ -n "$net" ]; then VPN_LOCAL="${net}1"; VPN_POOL="${net}2-${net}254"; fi
  [ -f /etc/xl2tpd/xl2tpd.conf ] && cp -n /etc/xl2tpd/xl2tpd.conf /etc/xl2tpd/xl2tpd.conf.asli
  cat >/etc/xl2tpd/xl2tpd.conf <<EOF
; Ditulis Gerbangku Lite. L2TP tanpa IPsec.
; IP tiap router diambil dari /etc/ppp/chap-secrets (diatur panel), pool di bawah hanya titipan.
[global]
port = 1701

[lns default]
ip range = ${VPN_POOL}
local ip = ${VPN_LOCAL}
require chap = yes
refuse pap = yes
require authentication = yes
name = l2tpd
pppoptfile = /etc/ppp/options.xl2tpd
length bit = yes
EOF
  cat >/etc/ppp/options.xl2tpd <<'EOF'
# Ditulis Gerbangku Lite
+mschap-v2
ipcp-accept-local
ipcp-accept-remote
noccp
auth
nodefaultroute
mtu 1400
mru 1400
lcp-echo-failure 4
lcp-echo-interval 30
connect-delay 5000
EOF
  if ! grep -qs "Gerbangku Lite" /etc/ppp/chap-secrets; then
    [ -f /etc/ppp/chap-secrets ] && cp -n /etc/ppp/chap-secrets /etc/ppp/chap-secrets.asli
    printf '%s\n' "# Ditulis Gerbangku Lite. Jangan diedit manual." >/etc/ppp/chap-secrets
  fi
  chmod 600 /etc/ppp/chap-secrets
  systemctl enable xl2tpd
  systemctl restart xl2tpd
  sleep 1
  systemctl is-active --quiet xl2tpd
}
step "Mengatur L2TP (xl2tpd, port 1701/udp, tanpa IPsec)" l2tp_config

# --------------------------------------------------------------- panel
panel_install() {
  mkdir -p "$APP_DIR/app/public"
  install -m 644 "$SRC_DIR/panel/server.js" "$APP_DIR/app/server.js"
  install -m 644 "$SRC_DIR/panel/public/index.html" "$APP_DIR/app/public/index.html"
  rm -rf "$APP_DIR/app/public/assets"
  cp -r "$SRC_DIR/panel/public/assets" "$APP_DIR/app/public/assets"
  chmod -R u=rwX,go=rX "$APP_DIR/app"
  chmod 700 "$APP_DIR"
  cat >/etc/systemd/system/gerbangku-lite.service <<EOF
[Unit]
Description=Gerbangku Lite (panel L2TP + port forward)
After=network-online.target xl2tpd.service
Wants=network-online.target

[Service]
Environment=GERBANGKU_PORT=${PANEL_PORT}
ExecStart=${NODE_BIN} ${APP_DIR}/app/server.js
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable gerbangku-lite
  systemctl restart gerbangku-lite
  sleep 2
  systemctl is-active --quiet gerbangku-lite
}
step "Memasang panel (layanan gerbangku-lite, port ${PANEL_PORT})" panel_install

# --------------------------------------------------------------- ufw
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  for r in 1701/udp "${PANEL_PORT}/tcp" 80/tcp 443/tcp; do ufw allow "$r" >>"$LOG" 2>&1; done
  ok "ufw aktif: 1701/udp, ${PANEL_PORT}/tcp, 80/tcp, 443/tcp dibuka"
fi

IP="$(curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')"
echo
ok "Gerbangku Lite terpasang"
echo
echo "  Buka panel : http://${IP}:${PANEL_PORT}"
echo "               lalu buat password admin di halaman pertama."
echo
echo "  Bila VPS punya firewall dari provider (security group), buka:"
echo "    1701/udp (L2TP), ${PANEL_PORT}/tcp (panel), 80+443/tcp (bila pakai domain),"
echo "    dan port publik setiap port forward yang Anda buat."
echo
echo "  Perintah berguna:"
echo "    systemctl status gerbangku-lite xl2tpd"
echo "    journalctl -u gerbangku-lite -f"
echo
