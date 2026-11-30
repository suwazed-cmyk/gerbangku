#!/bin/bash
# =====================================================================
#  Bersihkan pengaturan gerbangku dari VPS
#
#  Pemakaian (sebagai root, dari folder gerbangku):
#    bash bersihkan.sh                -> menu pilihan
#    bash bersihkan.sh portforward    -> hapus semua port forwarding saja
#    bash bersihkan.sh panel          -> hapus Gerbangku + akun VPN router + aturan firewall
#
#  Yang TIDAK dihapus: paket server VPN (xl2tpd/strongSwan/WireGuard) dan aplikasi
#  yang dipasang dari menu Aplikasi (hapus lewat panel sebelum menjalankan ini).
# =====================================================================

set -uo pipefail
GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[OK]${NC} $*"; }
info() { echo -e "     $*"; }
warn() { echo -e "${YELLOW}[PERHATIAN]${NC} $*"; }
fail() { echo -e "${RED}[GAGAL]${NC} $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "Jalankan sebagai root"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_DIR="/opt/gerbangku"
DATA="$APP_DIR/data.json"
SERVICE="/etc/systemd/system/gerbangku.service"
CHAP="/etc/ppp/chap-secrets"
ROUTE_SCRIPT="/etc/ppp/ip-up.d/gerbangku-routes"
XL2TPD_CONF="/etc/xl2tpd/xl2tpd.conf"
SYSCTL_FILE="/etc/sysctl.d/99-gerbangku.conf"
MARK_BEGIN="# >>> VPN-ACS (dikelola Gerbangku, jangan diedit manual) >>>"
MARK_END="# <<< VPN-ACS <<<"
STAMP="$(date +%Y%m%d-%H%M%S)"

konfirmasi() {
  local jawab
  echo
  echo -e "${YELLOW}$1${NC}"
  read -r -p "Ketik YA untuk melanjutkan: " jawab
  [ "$jawab" = "YA" ] || { echo "Dibatalkan, tidak ada yang diubah."; exit 0; }
}

# ---------- bagian-bagian ----------
hapus_firewall_panel() {
  command -v iptables >/dev/null 2>&1 || { warn "iptables tidak ada, lewati"; return 0; }
  local t
  for t in "nat PREROUTING GERBANGKU_PRE" "nat POSTROUTING GERBANGKU_POST" "filter FORWARD GERBANGKU_FWD"; do
    set -- $t
    while iptables -w -t "$1" -D "$2" -j "$3" 2>/dev/null; do :; done
    iptables -w -t "$1" -F "$3" 2>/dev/null || true
    iptables -w -t "$1" -X "$3" 2>/dev/null || true
  done
  ok "Aturan port forwarding & firewall panel dihapus dari iptables"
}

hapus_aturan_l2tp_polos() {
  command -v iptables >/dev/null 2>&1 || return 0
  while iptables -w -D INPUT -p udp --dport 1701 -m comment --comment gerbangku-l2tp -j ACCEPT 2>/dev/null; do :; done
  local f
  for f in /etc/iptables.rules /etc/iptables/rules.v4; do
    [ -f "$f" ] && grep -q "gerbangku-l2tp" "$f" && sed -i '/gerbangku-l2tp/d' "$f" && ok "Aturan L2TP tanpa IPsec dihapus dari $f"
  done
  ok "Port UDP 1701 untuk L2TP tanpa IPsec ditutup kembali (L2TP/IPsec tetap bisa dipakai)"
}

hapus_route_virtual() {
  [ -f "$DATA" ] || return 0
  command -v node >/dev/null 2>&1 || return 0
  local subnets s
  subnets="$(node -e 'try{const d=JSON.parse(require("fs").readFileSync(process.argv[1]));for(const s of d.sites||[])console.log(s.virtualSubnet)}catch(e){}' "$DATA")"
  for s in $subnets; do ip route del "$s" 2>/dev/null && info "route $s dihapus"; done
  ok "Route IP virtual dihapus"
}

hapus_akun_vpn() {
  if [ -f "$CHAP" ] && grep -qF "$MARK_BEGIN" "$CHAP"; then
    cp "$CHAP" "/root/backup-chap-secrets-$STAMP"
    awk -v b="$MARK_BEGIN" -v e="$MARK_END" '
      $0 == b { skip = 1; next }
      $0 == e { skip = 0; next }
      !skip { print }
    ' "$CHAP" > "$CHAP.tmp" && cat "$CHAP.tmp" > "$CHAP" && rm -f "$CHAP.tmp"
    ok "Akun VPN router dihapus dari $CHAP (backup: /root/backup-chap-secrets-$STAMP)"
  else
    info "Tidak ada akun VPN dari panel di $CHAP"
  fi
  if [ -f "$ROUTE_SCRIPT" ]; then rm -f "$ROUTE_SCRIPT"; ok "Script route otomatis $ROUTE_SCRIPT dihapus"; fi
}

kembalikan_xl2tpd() {
  [ -f "$XL2TPD_CONF" ] || return 0
  sed -i -E 's/^(\s*local ip\s*=\s*).*/\1172.21.21.1/; s/^(\s*ip range\s*=\s*).*/\1172.21.21.10-172.21.21.250/' "$XL2TPD_CONF"
  ok "xl2tpd dikembalikan ke bawaan vpnsetup.sh (local ip 172.21.21.1, pool .10-.250)"
  systemctl restart xl2tpd 2>/dev/null && ok "xl2tpd di-restart (semua sesi L2TP terputus)" || warn "Gagal restart xl2tpd"
}

hapus_layanan_panel() {
  systemctl disable --now gerbangku >/dev/null 2>&1 || true
  rm -f "$SERVICE"
  systemctl daemon-reload 2>/dev/null || true
  LO_IP=""
  if [ -f "$DATA" ]; then
    LO_IP="$(node -e 'try{const d=require(process.argv[1]);if(!(d.settings&&d.settings.zt))process.exit();const V=d.settings.virtual||{base:"10.11.0.0",size:32};const p=String(V.base).split(".").map(Number);console.log(p[0]===192?p[0]+"."+p[1]+"."+(p[2]+31)+".1":p[0]+"."+p[1]+"."+(Number(V.size)===254?254:255)+".1")}catch(e){}' "$DATA" 2>/dev/null)"
    cp "$DATA" "/root/backup-gerbangku-$STAMP.json"
    chmod 600 "/root/backup-gerbangku-$STAMP.json"
    ok "Data panel dibackup ke /root/backup-gerbangku-$STAMP.json"
    # Sertifikat HTTPS panel (jika dipakai) ikut dihapus supaya perpanjangan otomatis tidak gagal terus
    local dom
    dom="$(node -e 'try{const c=require(process.argv[1]).settings.cloudflare;if(c&&c.https)console.log(c.domain)}catch(e){}' "$DATA" 2>/dev/null)"
    if [ -n "$dom" ] && command -v certbot >/dev/null 2>&1; then
      certbot delete --cert-name "$dom" --non-interactive >/dev/null 2>&1 && ok "Sertifikat HTTPS $dom dihapus" || warn "Sertifikat HTTPS $dom tidak bisa dihapus otomatis (certbot delete --cert-name $dom)"
      warn "Record DNS $dom di Cloudflare tidak dihapus. Hapus manual di dashboard Cloudflare jika tidak dipakai."
    fi
  fi
  rm -rf "$APP_DIR"
  rm -f "$SYSCTL_FILE"
  # Alamat URL ACS di loopback (dipasang panel hanya jika ZeroTier dipakai)
  if [ -n "$LO_IP" ] && ip -4 addr show dev lo | grep -q "inet ${LO_IP}/32"; then
    ip addr del "${LO_IP}/32" dev lo 2>/dev/null && ok "Alamat ${LO_IP} dilepas dari loopback"
  fi
  ok "Layanan dan file Gerbangku dihapus"
}

cetak_script_mikrotik() {
  # Nama panel (sekarang + sebelumnya) dari backup data panel, untuk komentar aturan di MikroTik
  local src names
  src="$(ls -1t /root/backup-gerbangku-*.json 2>/dev/null | head -1)"
  [ -f "$DATA" ] && src="$DATA"
  names="$(node -e 'try{const s=require(process.argv[1]).settings||{};const l=[s.panelName||"Gerbangku"].concat(s.brandHistory||[],["Gerbangku"]);console.log(l.filter((n,i)=>n&&l.indexOf(n)===i).join("\n"))}catch(e){console.log("Gerbangku")}' "$src" 2>/dev/null)"
  [ -n "$names" ] || names="Gerbangku"
  echo
  echo -e "${GREEN}== Bersihkan juga setiap MikroTik ==${NC}"
  echo "Salin baris berikut ke Winbox > New Terminal di setiap MikroTik router:"
  echo
  local i
  for i in gbk-l2tp l2tp-acs; do echo "/interface l2tp-client remove [find where name=\"$i\"]"; done
  for i in gbk-wg wg-acs; do echo ":do { :local f [:parse \"/ip address remove [find where interface=\\\"$i\\\"]; /interface wireguard peers remove [find where interface=\\\"$i\\\"]; /interface wireguard remove [find where name=\\\"$i\\\"]\"]; \$f } on-error={}"; done
  for i in gbk-zt zt-acs; do echo ":do { :local f [:parse \"/zerotier interface remove [find where name=\\\"$i\\\"]\"]; \$f } on-error={}"; done
  while read -r n; do
    [ -n "$n" ] || continue
    echo "/ip route remove [find where comment=\"$n\"]"
    echo "/ip firewall nat remove [find where comment=\"$n\"]"
    echo "/ip firewall nat remove [find where comment~\"^$n - \"]"
    echo "/ip firewall filter remove [find where comment=\"$n\"]"
    echo "/ip firewall filter remove [find where comment~\"^$n - \"]"
    echo "/interface list member remove [find where comment=\"$n\"]"
  done <<< "$names"
  echo ':put "Pengaturan panel sudah dihapus dari MikroTik."'
  echo
}

# ---------- mode ----------
mode_portforward() {
  konfirmasi "Semua port forwarding (remote Winbox, Web ONT, dll) di SEMUA router akan dihapus. VPN dan router tetap ada."
  if [ -f "$DATA" ] && command -v node >/dev/null 2>&1; then
    cp "$DATA" "/root/backup-gerbangku-$STAMP.json"; chmod 600 "/root/backup-gerbangku-$STAMP.json"
    node -e 'const fs=require("fs");const f=process.argv[1];const d=JSON.parse(fs.readFileSync(f));let n=0;for(const s of d.sites||[]){n+=(s.forwards||[]).length;s.forwards=[]}fs.writeFileSync(f,JSON.stringify(d,null,2));console.log("     "+n+" port forwarding dihapus dari data panel")' "$DATA"
    ok "Data panel dibackup ke /root/backup-gerbangku-$STAMP.json"
  fi
  hapus_firewall_panel
  if systemctl is-active --quiet gerbangku 2>/dev/null; then
    systemctl restart gerbangku && ok "Panel di-restart"
  fi
}

mode_panel() {
  konfirmasi "Gerbangku, SEMUA akun VPN router, route IP virtual, dan aturan firewall panel akan dihapus. Semua MikroTik akan terputus dari VPS."
  hapus_route_virtual
  hapus_layanan_panel
  hapus_firewall_panel
  hapus_aturan_l2tp_polos
  hapus_akun_vpn
  kembalikan_xl2tpd
  cetak_script_mikrotik
}

menu() {
  echo -e "${GREEN}== Bersihkan gerbangku ==${NC}"
  echo "  1) Hapus semua port forwarding saja (VPN & router tetap)"
  echo "  2) Hapus Gerbangku + akun VPN router + aturan firewall"
  echo "  0) Batal"
  read -r -p "Pilih: " m
  case "$m" in
    1) mode_portforward ;;
    2) mode_panel ;;
    *) echo "Dibatalkan."; exit 0 ;;
  esac
}

case "${1:-menu}" in
  menu)        menu ;;
  portforward) mode_portforward ;;
  panel)       mode_panel ;;
  *) echo "Pemakaian: bash $0 [portforward|panel]"; exit 1 ;;
esac

echo
ok "Selesai."
