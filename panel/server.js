#!/usr/bin/env node
// =====================================================================
//  Gerbangku - VPN hub MikroTik: WireGuard/L2TP, IP virtual (NETMAP), dan aplikasi
//  Tanpa dependensi tambahan (hanya modul bawaan Node.js)
// =====================================================================
"use strict";

const http = require("http");
const https = require("https");
// Banyak VPS punya alamat IPv6 yang tidak bisa dipakai keluar: koneksi ke Telegram/Cloudflare
// gagal bila IPv6 dicoba lebih dulu. Dahulukan IPv4.
try {
  require("dns").setDefaultResultOrder("ipv4first");
} catch (e) {
  // Node lama: abaikan
}
const net = require("net");
const tls = require("tls");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const os = require("os");
const { execFile, spawn } = require("child_process");

// ---------- Konfigurasi ----------
const ROOT = process.env.GERBANGKU_FSROOT || ""; // hanya untuk pengujian
const PORT = parseInt(process.env.GERBANGKU_PORT || "8088", 10);
const HOST = process.env.GERBANGKU_HOST || "0.0.0.0";
// Hanya untuk pengujian (GERBANGKU_DRYRUN): port pengganti 80/443
const STD_HTTP = parseInt(process.env.GERBANGKU_STD_HTTP || "18080", 10);
const STD_HTTPS = parseInt(process.env.GERBANGKU_STD_HTTPS || "18443", 10);
const APP_DIR = __dirname;
const DATA_FILE = ROOT + "/opt/gerbangku/data.json";
const CHAP_FILE = ROOT + "/etc/ppp/chap-secrets";
const IPSEC_SECRETS = ROOT + "/etc/ipsec.secrets";
const ROUTE_SCRIPT = ROOT + "/etc/ppp/ip-up.d/gerbangku-routes";
const GENIE_ENV = ROOT + "/opt/genieacs/genieacs.env";
const GENIE_SVC = ROOT + "/etc/systemd/system/genieacs-cwmp.service"; // ExecStart versi patch memuat /opt/genieacs-app/
const DRY_RUN = process.env.GERBANGKU_DRYRUN === "1"; // tidak menjalankan perintah ip
const HISTORY_FILE = ROOT + "/opt/gerbangku/history.json";
const ACTIVITY_FILE = ROOT + "/opt/gerbangku/activity.json";
const CF_INI = ROOT + "/opt/gerbangku/cloudflare.ini";
const LE_LIVE = ROOT + "/etc/letsencrypt/live";
// Alamat layanan luar (bisa diganti untuk pengujian)
const TG_API = process.env.GERBANGKU_TG_API || "https://api.telegram.org";
const CF_API = process.env.GERBANGKU_CF_API || "https://api.cloudflare.com/client/v4";
const IP_TRACE = process.env.GERBANGKU_IP_TRACE || "https://cloudflare.com/cdn-cgi/trace";
const DOH_URL = process.env.GERBANGKU_DOH || "https://cloudflare-dns.com/dns-query";
const TICK_MS = parseInt(process.env.GERBANGKU_TICK_MS || "30000", 10);
const MIN_MS = parseInt(process.env.GERBANGKU_MIN_MS || "60000", 10); // panjang 1 menit (diperkecil hanya untuk pengujian)
const RETENTION_MS = 90 * 24 * 3600 * 1000; // riwayat & log disimpan 90 hari
const DAY_MS = 24 * 3600 * 1000;
const TIMEZONES = { "Asia/Jakarta": { label: "WIB", off: 7 }, "Asia/Makassar": { label: "WITA", off: 8 }, "Asia/Jayapura": { label: "WIT", off: 9 } };

const VERSION = "0.7.1";
const DEFAULT_BRAND = "Gerbangku";
const DEFAULT_TUNNEL_NET = "172.21.21.0/24";
const XL2TPD_CONF = ROOT + "/etc/xl2tpd/xl2tpd.conf";
const ACS_PORT = 7547;
const MARK_BEGIN = "# >>> VPN-ACS (dikelola Gerbangku, jangan diedit manual) >>>";
const MARK_END = "# <<< VPN-ACS <<<";
const FWD_AUTO_START = 20001; // port publik otomatis mulai dari sini
const RESERVED_PORTS = new Set([22, 25, 53, 80, 443, 500, 1701, 3000, 3300, 4500, 5432, 7547, 7557, 7567, 8080, 9993, 27017, PORT]);
// ZeroTier (controller di VPS, dikelola dari menu ZeroTier panel)
const ZT_API = process.env.GERBANGKU_ZT_API || "http://127.0.0.1:9993";
const ZT_TOKEN_FILE = ROOT + "/var/lib/zerotier-one/authtoken.secret";
const ZTNET_DIR = ROOT + "/opt/ztnet";
const WG_IFACE = "wg0";
const WG_DIR = ROOT + "/etc/wireguard";
const WG_CONF = WG_DIR + "/" + WG_IFACE + ".conf";
// Nama interface di MikroTik (nama lama ikut dibersihkan saat script dipasang ulang)
const L2TP_IFACE_MT = "gbk-l2tp";
const WG_IFACE_MT = "gbk-wg";
const ZT_IFACE_MT = "gbk-zt";
const OLD_IFACES_MT = ["l2tp-acs", "wg-acs", "zt-acs"];
// GenieACS NBI (hanya dibaca, untuk menghitung ONT per router)
const NBI_URL = process.env.GERBANGKU_NBI || "";
const GENIE_UNITS = [["genieacs-cwmp", "CWMP (ONT melapor)"], ["genieacs-nbi", "NBI (API)"], ["genieacs-fs", "File server"], ["genieacs-ui", "Web UI"]];
const SERVICE_PRESETS = {
  winbox: { label: "Winbox", port: 8291, proto: "tcp" },
  webfig: { label: "WebFig", port: 80, proto: "tcp" },
  api: { label: "API MikroTik", port: 8728, proto: "tcp" },
  ssh: { label: "SSH", port: 22, proto: "tcp" },
  ontweb: { label: "Web ONT", port: 80, proto: "tcp" },
  snmp: { label: "SNMP", port: 161, proto: "udp" },
  custom: { label: "Lainnya", port: 0, proto: "tcp" },
};

// ---------- Utilitas IP ----------
function ipToInt(ip) {
  const p = String(ip).trim().split(".");
  if (p.length !== 4) return null;
  let n = 0;
  for (const x of p) {
    if (!/^\d{1,3}$/.test(x)) return null;
    const v = parseInt(x, 10);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}
function intToIp(n) {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
}
function parseCidr(cidr) {
  const m = String(cidr || "").trim().match(/^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/);
  if (!m) return null;
  const ip = ipToInt(m[1]);
  const prefix = parseInt(m[2], 10);
  if (ip === null || prefix < 0 || prefix > 32) return null;
  const size = Math.pow(2, 32 - prefix);
  const net = ip - (ip % size);
  return { ip, net, prefix, size, aligned: ip === net, text: intToIp(net) + "/" + prefix };
}
function overlap(a, b) {
  return a.net < b.net + b.size && b.net < a.net + a.size;
}
// Jaringan VPN: .1 = VPS, separuh awal = IP tetap router, seperempat berikutnya = perangkat WireGuard, sisanya pool dinamis L2TP
function tunnelCfg(net) {
  const t = parseCidr(net || DEFAULT_TUNNEL_NET);
  const half = t.size / 2;
  return {
    net: t.text,
    cidr: t,
    local: intToIp(t.net + 1),
    first: t.net + (t.size >= 64 ? 10 : 2),
    last: t.net + half - 1,
    // Perangkat WireGuard (HP/laptop): seperempat ketiga; sisanya pool dinamis L2TP
    devFirst: t.net + half,
    devLast: t.net + half + t.size / 4 - 1,
    poolStart: intToIp(t.net + half + t.size / 4),
    poolEnd: intToIp(t.net + t.size - 2),
  };
}
// Jaringan VPN diambil dari bagian akhir blok IP virtual, jadi cukup satu pengaturan
function tun(d) {
  return tunnelCfg(vcfg(d).vpn.text);
}
// ---------- Rentang IP virtual ----------
// Semua router mendapat IP virtual dari satu rentang. MikroTik cukup punya satu route ke
// "blok" rentang ini (/16 untuk kelas A/B, /19 untuk 192.168.x), jadi rentang bisa diperbesar
// tanpa memasang ulang script di router.
const VIRTUAL_CHOICES = [
  "10.11.0.0", "10.19.0.0", "10.37.0.0", "10.57.0.0", "10.73.0.0", "10.89.0.0", "10.127.0.0", "10.149.0.0", "10.183.0.0", "10.221.0.0", "10.239.0.0",
  "172.24.0.0", "172.25.0.0", "172.26.0.0", "172.27.0.0", "172.28.0.0", "172.29.0.0", "172.30.0.0",
  "192.168.96.0", "192.168.128.0", "192.168.160.0", "192.168.192.0", "192.168.224.0",
];
const VIRTUAL_SIZES = { 16: 20, 32: 19, 64: 18, 128: 17, 254: 16 }; // jumlah router -> prefix rentang
const DEFAULT_VIRTUAL = { base: "10.11.0.0", size: 32 };
// LAN yang sering dipakai router; rentang yang memuatnya hanya diberi peringatan
const COMMON_LANS = ["192.168.0.0/24", "192.168.1.0/24", "192.168.88.0/24", "192.168.100.0/24", "10.0.0.0/24", "10.10.10.0/24", "10.5.50.0/24", "172.16.0.0/24"];
const CGNAT = parseCidr("100.64.0.0/10");
function vIsC(c) {
  return c.net >>> 16 === ((192 << 8) | 168);
}
function vClass(c) {
  return vIsC(c) ? "C" : c.net >>> 24 === 10 ? "A" : "B";
}
function vRange(base, size) {
  const pre = VIRTUAL_SIZES[size];
  const n = ipToInt(String(base || "").trim());
  if (!pre || n === null) return null;
  return parseCidr(`${intToIp(n)}/${pre}`);
}
// Blok = route di MikroTik: /16 untuk kelas A/B, /19 untuk 192.168.x. Rentang selalu dimulai dari awal blok.
function vBlock(range) {
  const bp = vIsC(range) ? 19 : 16;
  return parseCidr(`${intToIp(range.net)}/${bp}`);
}
// Jaringan VPN = /24 terakhir blok (254 router: /23 terakhir supaya slot router VPN cukup)
function vVpn(block, size) {
  const pre = size === 254 ? 23 : 24;
  return parseCidr(`${intToIp(block.net + block.size - Math.pow(2, 32 - pre))}/${pre}`);
}
function vcfg(d) {
  const v = (d && d.settings && d.settings.virtual) || DEFAULT_VIRTUAL;
  let size = parseInt(v.size, 10);
  let range = vRange(v.base, size);
  if (!range) {
    size = DEFAULT_VIRTUAL.size;
    range = vRange(DEFAULT_VIRTUAL.base, size);
  }
  const block = vBlock(range);
  const base = intToIp(range.net);
  const vpn = vVpn(block, size);
  return { base, size, range, block, vpn, text: range.text, blockText: block.text, custom: !VIRTUAL_CHOICES.includes(base), start: range.net, end: Math.min(range.net + range.size, vpn.net) - 1 };
}
function vLimit(V) {
  return Math.min(V.range.net + V.size * 256, V.range.net + V.range.size, (V.vpn || vVpn(vBlock(V.range), V.size)).net);
}
// Subnet IP virtual yang masih kosong untuk LAN berukuran /prefix
function vFreeList(d, prefix, opt) {
  opt = opt || {};
  const V = opt.v || vcfg(d);
  const sz = Math.pow(2, 32 - prefix);
  const end = vLimit(V);
  const used = opt.used || d.sites.filter((s) => s.id !== opt.except).map((s) => parseCidr(s.virtualSubnet)).filter(Boolean);
  const out = [];
  for (let net = V.range.net; net + sz <= end; net += sz) {
    const c = { net, size: sz };
    if (used.some((u) => overlap(u, c))) continue;
    out.push(intToIp(net) + "/" + prefix);
    if (out.length >= (opt.max || 1e9)) break;
  }
  return out;
}
function allocVirtual(d, prefix, exceptId) {
  return vFreeList(d, prefix, { except: exceptId, max: 1 })[0] || null;
}
// Pindahkan IP virtual semua router ke rentang baru dengan urutan yang sama; null bila tidak muat
function vRemap(d, V2) {
  const V1 = vcfg(d);
  const end = vLimit(V2);
  const res = {};
  const used = [];
  const later = [];
  for (const s of d.sites) {
    const c = parseCidr(s.virtualSubnet);
    if (c && cidrCovers(V1.range, c)) {
      const net = V2.range.net + (c.net - V1.range.net);
      const nc = { net, size: c.size };
      if (net + c.size <= end && !used.some((u) => overlap(u, nc))) {
        res[s.id] = intToIp(net) + "/" + c.prefix;
        used.push(nc);
        continue;
      }
    }
    later.push(s);
  }
  for (const s of later) {
    const f = vFreeList(d, parseCidr(s.realSubnet).prefix, { v: V2, used, max: 1 })[0];
    if (!f) return null;
    res[s.id] = f;
    used.push(parseCidr(f));
  }
  return res;
}
// Jaringan yang dipakai VPS sendiri (bukan VPN panel): dari "ip addr" dan "ip route"
async function vpsNets() {
  const out = [];
  const add = (text, dev) => {
    const c = parseCidr(text.includes("/") ? text : text + "/32");
    if (!c || c.prefix === 0 || /^(lo|wg\d*|ppp\d+|zt\w*|gbk\S*)$/.test(dev)) return;
    if (!out.some((x) => x.text === c.text)) out.push({ text: c.text, cidr: parseCidr(c.text), dev });
  };
  if (process.env.GERBANGKU_VPS_NETS !== undefined) {
    for (const x of process.env.GERBANGKU_VPS_NETS.split(",")) {
      const [t, dev] = x.trim().split(/\s+/);
      if (t) add(t, dev || "eth0");
    }
    return out;
  }
  const a = await run("ip", ["-o", "-4", "addr", "show"]);
  for (const line of a.out.split("\n")) {
    const m = line.match(/^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+\/\d+)/);
    if (m) add(m[2], m[1]);
  }
  const r = await run("ip", ["-4", "route", "show"]);
  for (const line of r.out.split("\n")) {
    const m = line.match(/^(\d+\.\d+\.\d+\.\d+(?:\/\d+)?)\s.*\bdev\s+(\S+)/);
    if (m) add(m[1], m[2]);
  }
  return out;
}
// Periksa rentang: error = ditolak, warns = peringatan saja
function vCheck(d, base, size, nets) {
  size = parseInt(size, 10);
  if (!VIRTUAL_SIZES[size]) return { error: "Pilih jumlah router: 16, 32, 64, 128, atau 254." };
  const n = ipToInt(String(base || "").trim());
  if (n === null) return { error: "Alamat rentang tidak valid. Contoh: 10.11.0.0" };
  const r = parseCidr(`${intToIp(n)}/${VIRTUAL_SIZES[size]}`);
  if (!isPrivateCidr(r)) return { error: "Rentang IP virtual harus IP private: 10.x, 172.16-31.x, atau 192.168.x." };
  if (vIsC(r) && size > 16) return { error: "Rentang 192.168.x paling banyak 16 router (sisa bloknya untuk jaringan VPN)." };
  const bp = vIsC(r) ? 19 : 16;
  const bs = Math.pow(2, 32 - bp);
  if (n % bs !== 0) return { error: `Alamat harus awal blok /${bp}, misalnya ${intToIp(n - (n % bs))}.` };
  const b = vBlock(r);
  const vpn = vVpn(b, size);
  const z = ztCfg(d);
  const zs = z && parseCidr(z.subnet);
  if (zs && overlap(b, zs)) return { error: `Bentrok dengan jaringan ZeroTier ${z.subnet}.` };
  for (const x of nets || []) {
    if (overlap(r, x.cidr)) return { error: `Dipakai VPS: ${x.text} di ${x.dev}.` };
    if (overlap(vpn, x.cidr)) return { error: `Jaringan VPN ${vpn.text} dipakai VPS: ${x.text} di ${x.dev}.` };
  }
  for (const s of d.sites) {
    const c = parseCidr(s.realSubnet);
    if (c && overlap(r, c)) return { error: `Bentrok dengan LAN router "${s.name}" (${s.realSubnet}).` };
    if (c && overlap(vpn, c)) return { error: `Jaringan VPN ${vpn.text} bentrok dengan LAN router "${s.name}" (${s.realSubnet}).` };
  }
  if (d.sites.length && !vRemap(d, { range: r, size, vpn })) return { error: `Tidak muat untuk ${d.sites.length} router yang sudah ada. Pilih jumlah router yang lebih besar.` };
  const T = tunnelCfg(vpn.text);
  if (d.sites.length > T.last - T.first + 1) return { error: `Jaringan VPN ${vpn.text} hanya muat ${T.last - T.first + 1} router.` };
  if ((d.devices || []).length > T.devLast - T.devFirst + 1) return { error: `Jaringan VPN ${vpn.text} hanya muat ${T.devLast - T.devFirst + 1} perangkat WireGuard.` };
  const warns = [];
  for (const t of COMMON_LANS) if (overlap(r, parseCidr(t)) || overlap(vpn, parseCidr(t))) warns.push(`${t} sering dipakai sebagai LAN router. Pastikan tidak ada router yang memakainya.`);
  for (const x of nets || []) if (overlap(b, x.cidr)) warns.push(`Route ${b.text} di MikroTik juga mencakup ${x.text} milik VPS (${x.dev}). Aman selama IP virtual tidak memakai bagian itu.`);
  return { range: r, block: b, vpn, size, warns };
}
// Pindahkan IP VPN router dan perangkat ke jaringan VPN baru dengan nomor host yang sama bila muat
function remapTunnel(d, oldT, nt) {
  const used = new Set();
  const pending = [];
  for (const site of d.sites) {
    const cand = nt.cidr.net + (ipToInt(site.tunnelIp) - oldT.cidr.net);
    if (cand >= nt.first && cand <= nt.last && !used.has(cand)) {
      used.add(cand);
      site.tunnelIp = intToIp(cand);
    } else pending.push(site);
  }
  for (const site of pending) {
    let n = nt.first;
    while (used.has(n)) n++;
    used.add(n);
    site.tunnelIp = intToIp(n);
  }
  for (const site of d.sites) {
    if (isWg(site)) {
      site.wgIp = site.tunnelIp;
      site.wgStale = true;
    }
    if (site.installedAt) site.netStale = true;
  }
  const dUsed = new Set();
  const devs = d.devices || [];
  for (const x of devs) {
    const cand = nt.devFirst + (ipToInt(x.ip) - oldT.devFirst);
    x.ip = cand >= nt.devFirst && cand <= nt.devLast && !dUsed.has(cand) ? intToIp(cand) : "";
    if (x.ip) dUsed.add(cand);
    x.stale = true;
  }
  for (const x of devs.filter((y) => !y.ip)) {
    let n = nt.devFirst;
    while (dUsed.has(n)) n++;
    dUsed.add(n);
    x.ip = intToIp(n);
  }
}
// Simpan rentang baru; IP virtual router dipindah dengan urutan yang sama
async function setVirtual(d, v) {
  const nets = await vpsNets();
  const chk = vCheck(d, v && v.base, v && v.size, nets);
  if (chk.error) return chk;
  const old = vcfg(d);
  if (old.range.text === chk.range.text && old.size === chk.size && d.settings.virtual && !d.settings.tunnelNet) return { changed: false, warns: chk.warns };
  const map = vRemap(d, { range: chk.range, size: chk.size, vpn: chk.vpn });
  const removed = [];
  let stale = 0;
  for (const s of d.sites) {
    const moved = map[s.id] !== s.virtualSubnet;
    if (moved) {
      removed.push(s.virtualSubnet);
      s.virtualSubnet = map[s.id];
    }
    if ((moved || old.block.text !== chk.block.text) && s.installedAt) {
      s.netStale = true;
      stale++;
    }
  }
  if (old.block.text !== chk.block.text) for (const x of d.devices || []) x.stale = true;
  const oldT = tun(d);
  d.settings.virtual = { base: intToIp(chk.range.net), size: chk.size };
  delete d.settings.tunnelNet;
  const nt = tun(d);
  const tunnelChanged = oldT.net !== nt.net;
  if (tunnelChanged) remapTunnel(d, oldT, nt);
  return { changed: true, removed, stale, warns: chk.warns, from: old.text, to: chk.range.text, tunnelChanged, vpnFrom: oldT.net, vpnTo: nt.net };
}
function vView(d) {
  const V = vcfg(d);
  return { base: V.base, size: V.size, range: V.text, block: V.blockText, vpn: V.vpn.text, custom: V.custom, cls: vClass(V.range), used: d.sites.length, free: vFreeList(d, 24).length };
}
// ---------- Rentang patch GenieACS (dikelola panel) ----------
// GenieACS memakai IP pengirim untuk Summon hanya bila IP itu ada di rentang ini.
// Panel menulisnya otomatis: rentang otomatis + IP virtual tiap router + rentang tambahan.
const PRIVATE_NETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];
function isPrivateCidr(c) {
  return PRIVATE_NETS.some((x) => {
    const p = parseCidr(x);
    return c.net >= p.net && c.net + c.size <= p.net + p.size;
  });
}
function cidrCovers(outer, inner) {
  return inner.net >= outer.net && inner.net + inner.size <= outer.net + outer.size;
}
function geniePatched() {
  try {
    return fs.readFileSync(GENIE_SVC, "utf8").split("\n").some((l) => l.startsWith("ExecStart=") && l.includes("/opt/genieacs-app/"));
  } catch (e) {
    return false;
  }
}
// Rentang tambahan dari isian Pengaturan: valid, private, tidak memuat jaringan VPN/ZeroTier
function checkGenieExtra(d, list) {
  const out = [];
  const T = tun(d);
  const z = ztCfg(d);
  const zsub = z ? parseCidr(z.subnet) : null;
  for (const raw of list) {
    const t = String(raw || "").trim();
    if (!t) continue;
    const c = parseCidr(t);
    if (!c) return { error: `Rentang "${t}" tidak valid. Contoh: 172.16.0.0/16` };
    if (!c.aligned) return { error: `Rentang "${t}" harus ditulis dari alamat awalnya. Mungkin maksud Anda ${c.text}` };
    if (c.prefix < 8) return { error: `Rentang ${c.text} terlalu besar (minimal /8).` };
    if (!isPrivateCidr(c)) return { error: `Rentang ${c.text} bukan IP private (10.x, 172.16-31.x, 192.168.x).` };
    if (overlap(c, T.cidr)) return { error: `Rentang ${c.text} memuat jaringan VPN L2TP ${T.net}. Router yang memakai masquerade akan salah alamat.` };
    if (zsub && overlap(c, zsub)) return { error: `Rentang ${c.text} memuat jaringan ZeroTier ${z.subnet}.` };
    if (!out.includes(c.text)) out.push(c.text);
  }
  return { list: out };
}
function genieRanges(d) {
  const pool = vcfg(d).range;
  const list = [pool];
  const extra = [];
  for (const t of (d.settings && d.settings.genieExtra) || []) {
    const c = parseCidr(t);
    if (c && !list.some((x) => cidrCovers(x, c))) {
      list.push(c);
      extra.push(c.text);
    }
  }
  const fromSites = [];
  for (const st of d.sites) {
    const c = parseCidr(st.virtualSubnet);
    if (c && !list.some((x) => cidrCovers(x, c))) {
      list.push(c);
      fromSites.push({ id: st.id, name: st.name, subnet: c.text });
    }
  }
  return { pool: pool.text, extra, fromSites, value: list.map((x) => x.text).join(",") };
}
// Pindahkan isian lama di genieacs.env (misalnya 10.20.0.0/16) menjadi rentang tambahan, sekali saja
function genieMigrate(d) {
  d.settings = d.settings || {};
  if (Array.isArray(d.settings.genieExtra)) return false;
  const cur = readGenieCidr();
  const keep = [];
  if (cur) {
    const pool = vcfg(d).range;
    for (const t of cur.split(",")) {
      const c = parseCidr(t.trim());
      if (!c || cidrCovers(pool, c) || d.sites.some((st) => st.virtualSubnet === c.text)) continue;
      const r = checkGenieExtra(d, [c.text]);
      if (r.list && r.list.length) keep.push(c.text);
    }
  }
  d.settings.genieExtra = keep;
  return true;
}
let GENIE_SYNC_BUSY = false;
// Tulis rentang ke genieacs.env dan restart genieacs-cwmp jika berubah
async function genieSync(d, req) {
  const cur = readGenieCidr();
  if (cur === null) return { skipped: true }; // GenieACS tidak di VPS ini
  if (genieMigrate(d)) saveData(d);
  // GenieACS asli (belum/tidak di-patch): jangan ubah apa pun. genieacs-virtualip.sh
  // me-restart panel setelah memasang patch, sehingga rentang langsung disesuaikan.
  if (!geniePatched()) return { skipped: true, unpatched: true };
  const want = genieRanges(d).value;
  if (cur === want || GENIE_SYNC_BUSY) return { ok: true, changed: false };
  GENIE_SYNC_BUSY = true;
  try {
    let t = fs.readFileSync(GENIE_ENV, "utf8");
    const line = `GENIEACS_CR_USE_REMOTE_ADDRESS=${want}`;
    if (/^GENIEACS_CR_USE_REMOTE_ADDRESS=.*$/m.test(t)) t = t.replace(/^GENIEACS_CR_USE_REMOTE_ADDRESS=.*$/m, line);
    else t = t.replace(/\n?$/, "\n") + line + "\n";
    fs.writeFileSync(GENIE_ENV, t);
    let restarted = false;
    if (geniePatched()) {
      const r = await run("systemctl", ["restart", "genieacs-cwmp"], 30000);
      restarted = r.code === 0;
      if (!restarted) console.error("Restart genieacs-cwmp gagal:", r.out.trim());
    }
    GENIE_CACHE.t = 0;
    logActivity(req || null, "Rentang patch GenieACS diperbarui", `${cur || "(kosong)"} → ${want}`);
    return { ok: true, changed: true, restarted };
  } catch (e) {
    console.error("Gagal menulis genieacs.env:", e.message);
    return { error: "Gagal menulis genieacs.env: " + e.message };
  } finally {
    GENIE_SYNC_BUSY = false;
  }
}
function insideGenie(sub, genieCidr) {
  if (genieCidr === null) return null; // GenieACS tidak ada di VPS ini
  const v = String(genieCidr || "").trim();
  if (!v) return false;
  if (["all", "true", "1", "yes"].includes(v.toLowerCase())) return true;
  const s = parseCidr(sub);
  return v.split(",").some((c) => {
    const g = parseCidr(c.trim());
    return g && s && s.net >= g.net && s.net + s.size <= g.net + g.size;
  });
}

// ---------- Data ----------
function loadData() {
  try {
    return JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
  } catch (e) {
    return { settings: {}, sites: [] };
  }
}
function saveData(d) {
  fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  const tmp = DATA_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(d, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, DATA_FILE);
  sseData();
}
// ---------- Data realtime ke browser (Server-Sent Events) ----------
// Browser membuka satu koneksi /api/events. Server mengirim tanda saat ada perubahan
// (router tersambung/putus, data panel berubah, kesehatan VPS), lalu halaman hanya
// memperbarui bagian yang berubah. Tidak ada lagi penyegaran berkala.
const SSE = new Set();
let SSE_DATA_T = null;
function sseSend(ev, data) {
  if (!SSE.size) return;
  const msg = `event: ${ev}\ndata: ${JSON.stringify(data || {})}\n\n`;
  for (const c of SSE) {
    try {
      c.res.write(msg);
    } catch (e) {
      SSE.delete(c);
    }
  }
}
function sseData() {
  if (!SSE.size) return;
  clearTimeout(SSE_DATA_T);
  SSE_DATA_T = setTimeout(() => sseSend("data"), 300);
}
function hashPassword(pw, salt) {
  salt = salt || crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(String(pw), salt, 64).toString("hex");
  return { salt, hash };
}
function checkPassword(pw, rec) {
  if (!rec || !rec.salt || !rec.hash) return false;
  const h = crypto.scryptSync(String(pw), rec.salt, 64);
  const r = Buffer.from(rec.hash, "hex");
  return h.length === r.length && crypto.timingSafeEqual(h, r);
}
function randomPassword(len) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
  const bytes = crypto.randomBytes(len);
  let s = "";
  for (let i = 0; i < len; i++) s += chars[bytes[i] % chars.length];
  return s;
}

// ---------- Baca info VPS ----------
function readPsk() {
  try {
    const t = fs.readFileSync(IPSEC_SECRETS, "utf8");
    const m = t.match(/PSK\s+"([^"]*)"/);
    return m ? m[1] : "";
  } catch (e) {
    return "";
  }
}
function readGenieCidr() {
  try {
    const t = fs.readFileSync(GENIE_ENV, "utf8");
    const m = t.match(/^GENIEACS_CR_USE_REMOTE_ADDRESS=(.*)$/m);
    return m ? m[1].trim() : "";
  } catch (e) {
    return null;
  }
}
function readGenieUiPort() {
  try {
    const t = fs.readFileSync(GENIE_ENV, "utf8");
    const m = t.match(/^GENIEACS_UI_PORT=(\d+)/m);
    return m ? parseInt(m[1], 10) : 3000;
  } catch (e) {
    return null; // GenieACS tidak ada di VPS ini
  }
}
// Alamat GenieACS UI: isian manual di Pengaturan, atau otomatis alamat VPS + port UI
function genieUrl(d, publicIp) {
  const manual = d.settings && d.settings.genieUrl;
  if (manual) return manual;
  const ga = genieApp(d);
  if (ga) {
    const base = panelPublicUrl({ publicIp }, d);
    return base ? base.replace(/\/$/, "") + addonPath(d, ga) + "/" : "";
  }
  const port = readGenieUiPort();
  if (port === null || !publicIp) return "";
  return `http://${publicIp}:${port}`;
}
function detectPublicIp() {

  const ifs = os.networkInterfaces();
  for (const name of Object.keys(ifs)) {
    for (const a of ifs[name] || []) {
      if (a.family !== "IPv4" && a.family !== 4) continue;
      if (a.internal) continue;
      const n = ipToInt(a.address);
      const priv =
        (n >>> 24) === 10 ||
        (n >>> 20) === ((172 << 4) | 1) ||
        (n >>> 16) === ((192 << 8) | 168) ||
        (n >>> 22) === ((100 << 2) | 1);
      if (!priv) return a.address;
    }
  }
  return "";
}
function brandOf(d) {
  return (d && d.settings && d.settings.panelName) || DEFAULT_BRAND;
}
// Nama sekarang + nama lama (untuk membersihkan komentar lama di MikroTik)
function brandsOf(d) {
  const list = [brandOf(d)].concat((d && d.settings && d.settings.brandHistory) || [], [DEFAULT_BRAND]);
  return list.filter((n, i) => n && list.indexOf(n) === i);
}
function settings(d) {
  const s = d.settings || {};
  const publicIp = s.publicIp || detectPublicIp();
  return {
    publicIp,
    panelUrl: panelPublicUrl({ publicIp }, d),
    psk: readPsk(),
    genieCidr: readGenieCidr(),
    useIpsec: !!s.useIpsec,
    tun: tun(d),
    virt: vcfg(d),
    zt: ztCfg(d),
    wg: wgCfg(d),
    brand: brandOf(d),
    brands: brandsOf(d),
  };
}

// ---------- Jalankan perintah ----------
function run(cmd, args, timeoutMs) {
  return new Promise((resolve) => {
    if (DRY_RUN && ((cmd === "ip" && (args[0] === "route" || args[0] === "addr")) || cmd === "iptables")) return resolve({ code: 0, out: "" });
    execFile(cmd, args, { timeout: timeoutMs || 15000, maxBuffer: 4 * 1024 * 1024 }, (err, stdout, stderr) => {
      const code = !err ? 0 : err.code === "ENOENT" ? -2 : typeof err.code === "number" ? err.code : 1;
      resolve({ code, out: (stdout || "") + (stderr || "") });
    });
  });
}
async function onlinePeers() {
  // Contoh baris: "7: ppp0    inet 172.21.21.1 peer 172.21.21.10/32 scope global ppp0"
  const r = await run("ip", ["-o", "-4", "addr", "show"]);
  const map = {};
  for (const line of r.out.split("\n")) {
    const m = line.match(/^\d+:\s+(\S+)\s+inet\s+\S+\s+peer\s+(\d+\.\d+\.\d+\.\d+)/);
    if (m) map[m[2]] = m[1];
  }
  return map;
}

// ---------- Tulis berkas VPS ----------
function writeChapSecrets(d) {
  let text = "";
  try {
    text = fs.readFileSync(CHAP_FILE, "utf8");
  } catch (e) {
    text = "";
  }
  const re = new RegExp(escapeRe(MARK_BEGIN) + "[\\s\\S]*?" + escapeRe(MARK_END) + "\\n?", "g");
  text = text.replace(re, "");
  if (text.length && !text.endsWith("\n")) text += "\n";
  let block = MARK_BEGIN + "\n";
  for (const s of d.sites.filter((x) => isL2tp(x))) {
    block += `"${s.username}" l2tpd "${s.password}" ${s.tunnelIp}\n`;
  }
  block += MARK_END + "\n";
  fs.mkdirSync(path.dirname(CHAP_FILE), { recursive: true });
  fs.writeFileSync(CHAP_FILE, text + block, { mode: 0o600 });
}
function writeRouteScript(d) {
  let sh = "#!/bin/sh\n";
  sh += "# Dibuat otomatis oleh Gerbangku - jangan diedit manual.\n";
  sh += "# Menambah route subnet virtual ONT saat L2TP MikroTik tersambung.\n";
  sh += 'case "$IPREMOTE" in\n';
  for (const s of d.sites.filter((x) => isL2tp(x))) {
    sh += `  ${s.tunnelIp}) ip route replace ${s.virtualSubnet} dev "$IFNAME" ;; # ${s.name.replace(/[^\w .-]/g, "")}\n`;
  }
  sh += "esac\nexit 0\n";
  fs.mkdirSync(path.dirname(ROUTE_SCRIPT), { recursive: true });
  fs.writeFileSync(ROUTE_SCRIPT, sh, { mode: 0o755 });
}
function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
function isZt(site) {
  return site && site.transport === "zt";
}
function isWg(site) {
  return site && site.transport === "wg";
}
function isL2tp(site) {
  return site && !isZt(site) && !isWg(site);
}
const TR_LABEL = { l2tp: "L2TP", zt: "ZeroTier", wg: "WireGuard" };
const trOf = (s) => (isZt(s) ? "zt" : isWg(s) ? "wg" : "l2tp");
function fwdTarget(site, f) {
  if (f.target === "router") return isZt(site) ? site.ztIp || "0.0.0.0" : isWg(site) ? site.wgIp || "0.0.0.0" : site.tunnelIp;
  const real = parseCidr(site.realSubnet);
  const virt = parseCidr(site.virtualSubnet);
  return intToIp(virt.net + (ipToInt(f.lanIp) - real.net));
}
function fwdProtos(f) {
  return f.proto === "both" ? ["tcp", "udp"] : [f.proto];
}
async function ipt(args) {
  return run("iptables", ["-w"].concat(args));
}
async function applyFirewall(d) {
  // Rantai khusus panel; dibangun ulang penuh setiap ada perubahan
  await ipt(["-t", "nat", "-N", "GERBANGKU_PRE"]);
  await ipt(["-t", "nat", "-N", "GERBANGKU_POST"]);
  await ipt(["-N", "GERBANGKU_FWD"]);
  await ipt(["-t", "nat", "-F", "GERBANGKU_PRE"]);
  await ipt(["-t", "nat", "-F", "GERBANGKU_POST"]);
  await ipt(["-F", "GERBANGKU_FWD"]);
  await ipt(["-A", "GERBANGKU_FWD", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"]);
  // Perangkat WireGuard (HP/laptop) boleh membuka semua router
  const T = tun(d);
  const devNet = `${intToIp(T.devFirst)}/${T.cidr.prefix + 2}`;
  for (const o of ["ppp+", WG_IFACE, "zt+"]) await ipt(["-A", "GERBANGKU_FWD", "-i", WG_IFACE, "-s", devNet, "-o", o, "-m", "comment", "--comment", "gerbangku perangkat", "-j", "ACCEPT"]);
  // Antar router: perangkat di satu router bisa membuka IP VPN / IP virtual router lain lewat VPS
  if (!(d.settings && d.settings.interSite === false)) {
    const vif = ["ppp+", WG_IFACE, "zt+"];
    for (const i of vif) for (const o of vif) await ipt(["-A", "GERBANGKU_FWD", "-i", i, "-o", o, "-m", "comment", "--comment", "gerbangku antar router", "-j", "ACCEPT"]);
  }
  for (const site of d.sites) {
    const oif = isZt(site) ? "zt+" : isWg(site) ? WG_IFACE : "ppp+";
    if (isZt(site) && !site.ztIp) continue; // router ZeroTier belum bergabung
    if (isWg(site) && !site.wgIp) continue;
    for (const f of site.forwards || []) {
      const target = fwdTarget(site, f);
      for (const p of fwdProtos(f)) {
        const c = ["-m", "comment", "--comment", `gerbangku ${site.username} ${f.label}`.slice(0, 250)];
        const src = f.allowFrom ? ["-s", f.allowFrom] : [];
        await ipt(["-t", "nat", "-A", "GERBANGKU_PRE", "-p", p].concat(src, ["-m", "addrtype", "--dst-type", "LOCAL", "--dport", String(f.publicPort), "-j", "DNAT", "--to-destination", `${target}:${f.targetPort}`], c));
        await ipt(["-t", "nat", "-A", "GERBANGKU_POST", "-o", oif, "-p", p, "-d", target, "--dport", String(f.targetPort), "-j", "MASQUERADE"].concat(c));
        await ipt(["-A", "GERBANGKU_FWD", "-o", oif, "-p", p].concat(src, ["-d", target, "--dport", String(f.targetPort), "-j", "ACCEPT"], c));
      }
    }
  }
  const jumps = [
    ["-t", "nat", "PREROUTING", "GERBANGKU_PRE"],
    ["-t", "nat", "POSTROUTING", "GERBANGKU_POST"],
    ["-t", "filter", "FORWARD", "GERBANGKU_FWD"],
  ];
  for (const [, table, chain, target] of jumps) {
    const chk = await ipt(["-t", table, "-C", chain, "-j", target]);
    if (chk.code !== 0) await ipt(["-t", table, "-I", chain, "1", "-j", target]);
  }
  try {
    if (!DRY_RUN) fs.writeFileSync(ROOT + "/proc/sys/net/ipv4/ip_forward", "1");
  } catch (e) {
    // abaikan
  }
}
// Samakan "local ip" dan "ip range" di xl2tpd.conf dengan jaringan VPN panel.
// Mengembalikan true jika berkas berubah.
function syncXl2tpd(d) {
  let text;
  try {
    text = fs.readFileSync(XL2TPD_CONF, "utf8");
  } catch (e) {
    return false;
  }
  const t = tun(d);
  let out = text.replace(/^(\s*local ip\s*=\s*).*$/m, `$1${t.local}`);
  out = out.replace(/^(\s*ip range\s*=\s*).*$/m, `$1${t.poolStart}-${t.poolEnd}`);
  if (out === text) return false;
  fs.writeFileSync(XL2TPD_CONF, out);
  return true;
}
async function restartXl2tpd() {
  await run("systemctl", ["restart", "xl2tpd"]);
}
async function applyAll(d, removedSubnets) {
  writeChapSecrets(d);
  writeRouteScript(d);
  await applyFirewall(d);
  for (const sub of removedSubnets || []) await run("ip", ["route", "del", sub]);
  const peers = await onlinePeers();
  for (const s of d.sites.filter((x) => isL2tp(x))) {
    const ifc = peers[s.tunnelIp];
    if (ifc) {
      // Pulihkan route ke alamat router: bisa tertutup route lama (misalnya router yang pindah dari WireGuard)
      await run("ip", ["route", "replace", `${s.tunnelIp}/32`, "dev", ifc]);
      await run("ip", ["route", "replace", s.virtualSubnet, "dev", ifc]);
    }
  }
  await ensureLoAddr(d);
  await acsFirewall(d);
  await genieSync(d);
  if (ztCfg(d)) {
    const r = await syncZtRoutes(d);
    if (r.error) console.error("Sinkron route ZeroTier gagal:", r.error);
  }
  if (wgCfg(d)) {
    const r = await wgApply(d);
    if (r.error) console.error("Sinkron WireGuard gagal:", r.error);
  }
}

// ---------- Alokasi ----------
// Akun L2TP yang dibuat manual (di luar blok panel) supaya tidak bentrok
function manualChapEntries() {
  let text = "";
  try {
    text = fs.readFileSync(CHAP_FILE, "utf8");
  } catch (e) {
    return { users: new Set(), ips: new Set() };
  }
  const re = new RegExp(escapeRe(MARK_BEGIN) + "[\\s\\S]*?" + escapeRe(MARK_END), "g");
  text = text.replace(re, "");
  const users = new Set();
  const ips = new Set();
  for (const line of text.split("\n")) {
    const t = line.trim();
    if (!t || t.startsWith("#")) continue;
    const m = t.match(/^"?([^"\s]+)"?\s+\S+\s+"?[^"]*"?\s+"?([\d.]+)?"?/);
    if (m) {
      users.add(m[1]);
      if (m[2]) ips.add(m[2]);
    }
  }
  return { users, ips };
}
function allocTunnelIp(d, exceptId) {
  const used = new Set(d.sites.filter((s) => s.id !== exceptId).map((s) => s.tunnelIp));
  for (const ip of manualChapEntries().ips) used.add(ip);
  const t = tun(d);
  for (let n = t.first; n <= t.last; n++) {
    const ip = intToIp(n);
    if (!used.has(ip)) return ip;
  }
  return null;
}

// ---------- Script MikroTik ----------
// Semua isi script berada di satu blok { }: bila pemeriksaan bentrok gagal, tidak ada yang diubah,
// baik script di-paste di terminal maupun dijalankan lewat /import.
// Semua yang dibuat script untuk satu router memakai satu komentar: gerbangku-<id router>,
// misalnya gerbangku-router1 (dari user VPN, tetap walau router di-rename). Hapusnya persis komentar itu.
const MT_IFACES = [L2TP_IFACE_MT, WG_IFACE_MT, ZT_IFACE_MT].concat(OLD_IFACES_MT);
const mtq = (x) => String(x).replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\$/g, "\\$");
// Teks bebas (nama router, nama panel) di script: tanpa baris baru/karakter kontrol;
// mts untuk di dalam "..." (tanda kutip, \ dan $ di-escape), mtLine untuk baris komentar #.
const mtLine = (x) => String(x).replace(/[\x00-\x1f\x7f]+/g, " ");
const mts = (x) => mtq(mtLine(x));
function mtTag(site) {
  return "gerbangku-" + String(site.username || site.id || "router").replace(/^(gbk|acs)-/, "");
}
// Interface VPN dihapus per menu lewat :parse, jadi menu yang tidak ada di router ini
// (wireguard di v6, zerotier tanpa paket) dilewati tanpa membatalkan script.
// ("/interface remove [find ...]" ditolak parser RouterOS 7, jadi tidak dipakai.)
const MT_IFACE_MENUS = ["/interface wireguard peers", "/interface l2tp-client", "/interface wireguard", "/zerotier interface"];
function mtIfaceRemove(queries) {
  const qs = queries.map((q) => `"${mtq(q)}"`).join(";");
  const ms = MT_IFACE_MENUS.map((m) => `"${m}"`).join(";");
  return `:foreach q in={${qs}} do={ :foreach m in={${ms}} do={ :do { :local f [:parse ($m . " remove [find " . $q . "]")]; $f } on-error={} } }`;
}
// Hapus pengaturan router ini sebelumnya ($c = komentar router ini)
function mtCleanup(tag) {
  return [
    mtIfaceRemove([`comment="${tag}"`]),
    `/ip address remove [find comment=$c]; /ip route remove [find comment=$c]; /ip firewall nat remove [find comment=$c]; /ip firewall filter remove [find comment=$c]`,
  ];
}
// Pemeriksaan di router: rentang IP virtual dan jaringan VPN tidak boleh dipakai alamat, pool, atau route router ini.
// $cek menerima "a.b.c.d/nn", "a.b.c.d-e.f.g.h" atau "a.b.c.d" dan bernilai true bila bertumpuk (batas ditulis langsung).
function mtCheckLines(st) {
  const V = st.virt;
  const s1 = V.start, e1 = V.end, s2 = V.vpn.net, e2 = V.vpn.net + V.vpn.size - 1;
  return [
    `:local cek do={ :local s [:tostr $1]; :local p [:find $s "/"]; :local q [:find $s "-"]; :local n; :local m; :if ([:typeof $p] = "num") do={ :set n ([:toip [:pick $s 0 $p]] - 0.0.0.0); :local l [:tonum [:pick $s ($p + 1) [:len $s]]]; :local z 1; :if ($l < 32) do={ :for k from=1 to=(32 - $l) do={ :set z ($z * 2) } }; :set n ($n - ($n % $z)); :set m ($n + $z - 1) } else={ :if ([:typeof $q] = "num") do={ :set n ([:toip [:pick $s 0 $q]] - 0.0.0.0); :set m ([:toip [:pick $s ($q + 1) [:len $s]]] - 0.0.0.0) } else={ :set n ([:toip $s] - 0.0.0.0); :set m $n } }; :return (($n <= ${e1} && ${s1} <= $m) || ($n <= ${e2} && ${s2} <= $m)) }`,
    `:foreach i in=[/ip address find] do={ :local a [/ip address get $i address]; :local f [/ip address get $i interface]; :if ([:pick $f 0 4] != "gbk-" && [/ip address get $i comment] != $c && [$cek $a]) do={ :set err ("alamat " . $a . " di " . $f) } }`,
    `:foreach i in=[/ip pool find] do={ :foreach r in=[:toarray [/ip pool get $i ranges]] do={ :if ([$cek $r]) do={ :set err ("pool " . [/ip pool get $i name]) } } }`,
    `:foreach i in=[/ip route find] do={ :local d [:tostr [/ip route get $i dst-address]]; :if ($d != "0.0.0.0/0" && [/ip route get $i comment] != $c && [:typeof [:find [:tostr [/ip route get $i gateway]] "gbk-"]] = "nil" && [$cek $d]) do={ :set err ("route " . $d) } }`,
  ];
}
// Isi script: keterangan, pemeriksaan, hapus pengaturan lama, lalu pasang (hanya bila tidak bentrok)
function mtWrap(s, st, label, body, iface, gw) {
  const V = st.virt;
  const nm = s.netmap !== false;
  const b = mts(st.brand);
  const name = mts(s.name);
  return [
    `# ${mtLine(st.brand)} · ${mtLine(s.name)} · ${label} · ${nm ? `LAN ${s.realSubnet} = virtual ${s.virtualSubnet}` : "tanpa NETMAP"}`,
    `{`,
    `:local c "${mtTag(s)}"; :local err ""`,
    ...mtCheckLines(st),
    `:if ($err != "") do={ :put ("GAGAL: ${V.text} / ${V.vpn.text} bentrok dengan " . $err); :log error ("${b} GAGAL: bentrok dengan " . $err) } else={`,
    ...mtCleanup(mtTag(s)),
    ...body,
    // WireGuard: alamat VPN memakai prefix blok, jadi route ke blok dibuat otomatis (DAC).
    // L2TP (alamat /32) dan ZeroTier (lewat gateway) tetap butuh route static.
    ...(isWg(s) ? [] : [`/ip route add dst-address=${V.blockText} gateway=${gw || iface} comment=$c`]),
    ...(nm
      ? [
          `/ip firewall nat add chain=srcnat src-address=${s.realSubnet} out-interface=${iface} action=netmap to-addresses=${s.virtualSubnet} comment=$c`,
          `/ip firewall nat add chain=dstnat dst-address=${s.virtualSubnet} action=netmap to-addresses=${s.realSubnet} comment=$c`,
        ]
      : []),
    `/ip firewall filter add chain=input in-interface=${iface} action=accept comment=$c`,
    `:do { /ip firewall nat move [find comment=$c] destination=0; /ip firewall filter move [find comment=$c] destination=0 } on-error={}`,
    ...(s.joinKey && st.panelUrl && isZt(s)
      ? [`:do { :delay 3s; :local nid [:pick [/zerotier get [find name="zt1"] identity] 0 10]; /tool fetch url=("${st.panelUrl}/api/zt/join\\?k=${s.joinKey}&n=" . $nid) check-certificate=no keep-result=no } on-error={ :put "Node ID belum terlapor, pilih router di panel." }`]
      : []),
    `:put "${b}: ${name} terpasang (${label})"; :log info "${b}: ${name} terpasang (${label})"`,
    `}`,
    `}`,
  ].join("\n");
}
// Kunci acak per router ZeroTier: script MikroTik memakainya untuk melapor Node ID ke panel
function ensureJoinKey(site) {
  if (!isZt(site) || site.joinKey) return false;
  site.joinKey = crypto.randomBytes(12).toString("hex");
  return true;
}
// Alamat panel yang bisa dijangkau MikroTik lewat internet
function panelPublicUrl(st, d) {
  const cf = d && d.settings && d.settings.cloudflare;
  const std = STD_ON;
  if (cf && cf.https && cf.domain) return std ? `https://${cf.domain}${portSfx("https")}` : `https://${cf.domain}:${PORT}`;
  return st.publicIp ? (std ? `http://${st.publicIp}${portSfx("http")}` : `http://${st.publicIp}:${PORT}`) : "";
}
function mikrotikScriptZt(s, st) {
  const z = st.zt || {};
  return mtWrap(s, st, "ZeroTier", [
    `/zerotier enable zt1`,
    `/zerotier interface add name=${ZT_IFACE_MT} network=${z.nwid || "NETWORK_ID"} instance=zt1 allow-managed=yes disabled=no comment=$c`,
  ], ZT_IFACE_MT, z.vpsIp || "IP_ZEROTIER_VPS");
}
function mikrotikScriptWg(s, st) {
  const w = st.wg || {};
  const ep = st.publicIp || "IP_PUBLIK_VPS";
  return mtWrap(s, st, "WireGuard", [
    `/interface wireguard add name=${WG_IFACE_MT} private-key="${s.wgPriv || "KUNCI_ROUTER"}" mtu=1420 comment=$c`,
    `/interface wireguard peers add interface=${WG_IFACE_MT} public-key="${w.pub || "KUNCI_VPS"}" endpoint-address=${ep} endpoint-port=${w.port || 51820} allowed-address=${st.virt.blockText} persistent-keepalive=25s comment=$c`,
    `/ip address add address=${s.wgIp || s.tunnelIp}/${st.virt.block.prefix} interface=${WG_IFACE_MT} comment=$c`,
  ], WG_IFACE_MT);
}
function mikrotikScript(s, st) {
  if (isZt(s)) return mikrotikScriptZt(s, st);
  if (isWg(s)) return mikrotikScriptWg(s, st);
  const ipsec = st.useIpsec ? ` use-ipsec=yes ipsec-secret="${st.psk || "PSK_VPS"}"` : "";
  return mtWrap(s, st, st.useIpsec ? "L2TP/IPsec" : "L2TP", [
    `/interface l2tp-client add name=${L2TP_IFACE_MT} connect-to=${st.publicIp || "IP_PUBLIK_VPS"} user="${s.username}" password="${s.password}"${ipsec} add-default-route=no disabled=no comment=$c`,
  ], L2TP_IFACE_MT);
}
// Script hapus router ini: komentar gerbangku-<id> + sisa versi lama (nama interface dan komentar lama)
function mikrotikRemoveScript(st, site) {
  const tag = mtTag(site);
  const old = ["gerbangku", "gerbangku-vpn", "gerbangku-route", "gerbangku-netmap", "gerbangku-input"].concat(st.brands || [st.brand]).map(mtLine);
  return [
    `# Hapus ${mtLine(st.brand)} · ${mtLine(site.name)}`,
    `{`,
    `:local c "${tag}"`,
    ...mtCleanup(tag),
    // Sisa versi lama: nama interface dan komentar lama
    mtIfaceRemove(["l2tp-acs", "wg-acs", "zt-acs"].map((n) => `name="${n}"`).concat(old.map((o) => `comment="${mtq(o)}"`))),
    `:foreach o in={${old.map((x) => `"${mtq(x)}"`).join(";")}} do={ :do { /ip route remove [find comment=$o]; /ip firewall nat remove [find comment=$o]; /ip firewall filter remove [find comment=$o]; /ip firewall nat remove [find comment~("^" . $o . " - ")]; /ip firewall filter remove [find comment~("^" . $o . " - ")] } on-error={} }`,
    `:put "${mts(st.brand)}: ${mts(site.name)} sudah dihapus"`,
    `}`,
  ].join("\n");
}
// IP publik ISP tiap router (alamat asal koneksi VPN):
//  WireGuard dari endpoint peer, L2TP dari ipparam pppd (diisi xl2tpd dengan IP peer), ZeroTier dari jalur aktif peer.
const PUBIP = new Map();
let PUBIP_AT = 0;
async function refreshPublicIps(d) {
  if (Date.now() - PUBIP_AT < 15000) return;
  PUBIP_AT = Date.now();
  const out = new Map();
  const host = (e) => { const m = String(e || "").match(/^\[?([0-9a-fA-F:.]+?)\]?[:/]\d+$/); return m ? m[1] : ""; };
  for (const x of d.sites) if (isWg(x)) { const ip = host((WG_PEERS.get(x.wgPub) || {}).endpoint); if (ip) out.set(x.id, ip); }
  // L2TP: /var/run/pppN.pid -> pppd -> "ipparam <IP peer>"; pppN -> IP tunnel router
  try {
    const peers = await onlinePeers();
    const byIf = {};
    for (const [ip, ifc] of Object.entries(peers)) byIf[ifc] = ip;
    for (const f of fs.readdirSync(ROOT + "/var/run")) {
      const m = f.match(/^(ppp\d+)\.pid$/);
      if (!m || !byIf[m[1]]) continue;
      const pid = parseInt(fs.readFileSync(`${ROOT}/var/run/${f}`, "utf8"), 10);
      const argv = fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0");
      const i = argv.indexOf("ipparam");
      const ip = i >= 0 ? argv[i + 1] : "";
      if (!ipToInt(ip) && ipToInt(ip) !== 0) continue;
      const site = d.sites.find((x) => isL2tp(x) && x.tunnelIp === byIf[m[1]]);
      if (site) out.set(site.id, ip);
    }
  } catch (e) { /* tidak ada pppd */ }
  if (d.sites.some(isZt) && ztToken()) {
    const r = await ztApi("GET", "/peer");
    if (r.ok && Array.isArray(r.json)) {
      for (const pr of r.json) {
        const site = d.sites.find((x) => isZt(x) && x.ztNode === pr.address);
        const path = (pr.paths || []).find((q) => q.active && q.preferred) || (pr.paths || []).find((q) => q.active);
        const ip = site && path ? host(path.address) : "";
        if (ip) out.set(site.id, ip);
      }
    }
  }
  // IP lama tetap ditampilkan (terakhir terlihat) bila router sedang terputus
  for (const [k, v] of out) PUBIP.set(k, v);
  for (const k of Array.from(PUBIP.keys())) if (!d.sites.some((x) => x.id === k)) PUBIP.delete(k);
}
function siteView(s, st, links, h, now) {
  const real = parseCidr(s.realSubnet);
  const virt = parseCidr(s.virtualSubnet);
  const online = !!(links && links[s.id]);
  const r = h && h.sites[s.id];
  const up = h ? siteUptime(s, h, now || Date.now()) : null;
  return {
    state: siteState(s, online),
    installedAt: s.installedAt || null,
    downSince: !online && r && r.state === "down" ? r.since : null,
    uptime7: up ? up.d7 : null,
    id: s.id,
    name: s.name,
    note: s.note || "",
    username: s.username,
    password: s.password,
    tunnelIp: s.tunnelIp,
    realSubnet: s.realSubnet,
    virtualSubnet: s.virtualSubnet,
    realGateway: intToIp(real.net + 1),
    virtualGateway: intToIp(virt.net + 1),
    createdAt: s.createdAt,
    online,
    iface: (links && links[s.id]) || "",
    transport: trOf(s),
    wgIp: s.wgIp || "",
    wgPub: s.wgPub || "",
    wgStale: !!s.wgStale,
    netStale: !!s.netStale,
    netmap: s.netmap !== false,
    wg: isWg(s) ? wgPeerView(s) : null,
    publicIp: PUBIP.get(s.id) || "",
    ztNode: s.ztNode || "",
    ztIp: s.ztIp || "",
    ztStale: !!s.ztStale,
    acsUrl: acsUrlOf(st),
    inGenie: insideGenie(s.virtualSubnet, st.genieCidr),
    forwards: (s.forwards || []).map((f) => ({
      id: f.id,
      service: f.service,
      label: f.label,
      proto: f.proto,
      publicPort: f.publicPort,
      target: f.target,
      lanIp: f.lanIp || "",
      targetPort: f.targetPort,
      allowFrom: f.allowFrom || "",
      targetIp: fwdTarget(s, f),
      remote: `${st.publicIp || "IP_VPS"}:${f.publicPort}`,
    })),
    script: mikrotikScript(s, st),
    removeScript: mikrotikRemoveScript(st, s),
    mtTag: mtTag(s),
  };
}

// ---------- Validasi ----------
function validateSite(d, input, existing) {
  const name = String(input.name || "").trim();
  if (name.length < 2 || name.length > 40) return "Nama router 2-40 karakter.";
  if (/[\x00-\x1f\x7f]/.test(name)) return "Nama router tidak boleh berisi baris baru atau karakter kontrol.";
  if (d.sites.some((s) => s !== existing && s.name.toLowerCase() === name.toLowerCase()))
    return "Nama router sudah dipakai.";
  const sub = parseCidr(input.realSubnet);
  if (!sub) return "Subnet LAN tidak valid. Contoh yang benar: 192.168.10.0/24";
  if (sub.prefix < 16 || sub.prefix > 29) return "Ukuran subnet LAN harus antara /16 sampai /29.";
  if (!sub.aligned) return `Subnet LAN harus ditulis dari alamat awalnya. Mungkin maksud Anda ${sub.text}`;
  const T = tun(d);
  if (overlap(sub, T.cidr)) return `Subnet LAN tidak boleh bentrok dengan jaringan VPN ${T.net}.`;
  const V = vcfg(d);
  if (overlap(sub, V.range)) return `Subnet LAN ${sub.text} bentrok dengan rentang IP virtual ${V.text}. Ganti rentang IP virtual di Pengaturan → Jaringan.`;
  if (overlap(sub, CGNAT)) return "Subnet LAN tidak boleh di 100.64.0.0/10 (CGNAT).";
  const zc = ztCfg(d);
  const zsub = zc && parseCidr(zc.subnet);
  if (input.transport === "zt" && !addonInstalled(d, "zerotier")) return "Aplikasi ZeroTier belum dipasang. Pasang dulu di menu Aplikasi.";
  if (input.transport === "zt" && !zc) return "ZeroTier belum diatur. Buka menu ZeroTier di panel, lalu hubungkan VPS ke jaringan.";
  if (zsub && overlap(sub, zsub)) return `Subnet LAN tidak boleh bentrok dengan jaringan ZeroTier ${zc.subnet}.`;
  if (input.transport === "wg" && !wgCfg(d)) return "WireGuard belum siap di VPS. Jalankan ulang install.sh.";
  if (input.ztNode && !/^[0-9a-f]{10}$/i.test(String(input.ztNode).trim())) return "Node ID ZeroTier harus 10 karakter (0-9, a-f). Lihat di Winbox → ZeroTier.";
  const others = d.sites.filter((s) => s !== existing);
  const vtext = String(input.virtualSubnet || "").trim();
  if (vtext) {
    const v = parseCidr(vtext);
    if (!v || !v.aligned) return "IP virtual tidak valid. Pilih dari daftar.";
    if (v.prefix !== sub.prefix) return `Ukuran IP virtual harus sama dengan subnet LAN (/${sub.prefix}). Pilih ulang dari daftar.`;
    if (!cidrCovers(V.range, v) || v.net + v.size > vLimit(V)) return `IP virtual harus di dalam rentang ${V.text}. Pilih dari daftar.`;
    const clash = others.find((o) => overlap(v, parseCidr(o.virtualSubnet)));
    if (clash) return `IP virtual ${v.text} sudah dipakai router "${clash.name}". Pilih yang lain.`;
  } else if (!vFreeList(d, sub.prefix, { except: existing && existing.id, max: 1 }).length) {
    return `Rentang IP virtual ${V.text} penuh untuk LAN /${sub.prefix}. Perbesar jumlah router di Pengaturan → Jaringan.`;
  }
  if (existing && input.netmap === false && (existing.forwards || []).some((f) => f.target === "lan"))
    return "Router ini punya port forwarding ke perangkat LAN. Hapus dulu sebelum mematikan NETMAP.";
  if (existing && (existing.forwards || []).some((f) => f.target === "lan" && !inSubnet(f.lanIp, sub)))
    return "Ada port forwarding ke perangkat di luar subnet LAN baru. Hapus port forwarding itu dulu.";
  return null;
}
function inSubnet(ip, sub) {
  const n = ipToInt(ip);
  return n !== null && n >= sub.net && n < sub.net + sub.size;
}

// ---------- Port forwarding ----------
function usedPublicPorts(d, exceptFwdId) {
  const used = new Set();
  for (const s of d.sites)
    for (const f of s.forwards || []) {
      if (f.id === exceptFwdId) continue;
      for (const p of fwdProtos(f)) used.add(p + ":" + f.publicPort);
    }
  return used;
}
function validateForward(d, site, b, existing) {
  const service = SERVICE_PRESETS[b.service] ? b.service : "custom";
  const preset = SERVICE_PRESETS[service];
  const proto = ["tcp", "udp", "both"].includes(b.proto) ? b.proto : preset.proto;
  const target = b.target === "lan" ? "lan" : "router";
  let label = String(b.label || "").trim().slice(0, 30) || preset.label;
  const targetPort = parseInt(b.targetPort || preset.port, 10);
  if (!(targetPort >= 1 && targetPort <= 65535)) return { error: "Port tujuan harus 1-65535." };
  let lanIp = "";
  if (target === "lan" && site.netmap === false) return { error: "NETMAP router ini mati, jadi perangkat LAN tidak bisa dibuka. Aktifkan NETMAP di Ubah router." };
  if (target === "lan") {
    lanIp = String(b.lanIp || "").trim();
    if (ipToInt(lanIp) === null) return { error: "IP perangkat tidak valid. Contoh: 10.0.0.25" };
    const real = parseCidr(site.realSubnet);
    if (!inSubnet(lanIp, real))
      return { error: `IP perangkat harus di dalam subnet LAN router ini (${site.realSubnet}).` };
  }
  const used = usedPublicPorts(d, existing && existing.id);
  const protos = proto === "both" ? ["tcp", "udp"] : [proto];
  const free = (port) => !RESERVED_PORTS.has(port) && !gwInRange(d, port) && protos.every((p) => !used.has(p + ":" + port));
  let publicPort;
  if ((b.publicPort === undefined || b.publicPort === null || String(b.publicPort).trim() === "") && existing && free(existing.publicPort)) {
    publicPort = existing.publicPort; // diubah tanpa isi port publik: port lama dipertahankan
  } else if (b.publicPort === undefined || b.publicPort === null || String(b.publicPort).trim() === "") {
    publicPort = FWD_AUTO_START;
    while (publicPort <= 65535 && !free(publicPort)) publicPort++;
    if (publicPort > 65535) return { error: "Port publik penuh." };
  } else {
    publicPort = parseInt(b.publicPort, 10);
    if (!(publicPort >= 1024 && publicPort <= 65535)) return { error: "Port publik harus 1024-65535." };
    if (RESERVED_PORTS.has(publicPort)) return { error: `Port ${publicPort} sudah dipakai layanan VPS. Pilih port lain.` };
    if (gwInRange(d, publicPort)) return { error: `Port ${publicPort} dipakai web ONT (${GW_FROM}-${GW_TO}). Pilih port lain.` };
    if (!free(publicPort)) {
      const owner = d.sites.find((s) => (s.forwards || []).some((f) => f.publicPort === publicPort));
      return { error: `Port publik ${publicPort} sudah dipakai${owner ? ` di router "${owner.name}"` : ""}. Pilih port lain atau kosongkan untuk otomatis.` };
    }
  }
  const dupe = (site.forwards || []).find(
    (f) => f !== existing && f.target === target && (f.lanIp || "") === lanIp && f.targetPort === targetPort && fwdProtos(f).some((p) => protos.includes(p)),
  );
  if (dupe) return { error: `Tujuan ini sudah punya port forwarding (${dupe.label}, port publik ${dupe.publicPort}).` };
  // Hanya dari IP/jaringan tertentu (opsional), misalnya server pemantau SNMP
  let allowFrom = String(b.allowFrom || "").trim();
  if (allowFrom) {
    const c = parseCidr(allowFrom.includes("/") ? allowFrom : allowFrom + "/32");
    if (!c) return { error: "Isian \"Hanya dari IP\" tidak valid. Contoh: 103.20.30.40 atau 103.20.30.0/24" };
    allowFrom = c.prefix === 32 ? intToIp(c.net) : c.text;
  }
  if (service === "custom" && !String(b.label || "").trim()) label = `Port ${targetPort}`;
  return {
    fwd: {
      id: existing ? existing.id : crypto.randomBytes(4).toString("hex"),
      service,
      label,
      proto,
      publicPort,
      target,
      lanIp,
      targetPort,
      allowFrom,
    },
  };
}
function tcpCheck(host, port) {
  return new Promise((resolve) => {
    if (DRY_RUN) return resolve(false);
    const net = require("net");
    const sock = net.connect({ host, port, timeout: 3000 });
    const done = (v) => {
      sock.destroy();
      resolve(v);
    };
    sock.on("connect", () => done(true));
    sock.on("timeout", () => done(false));
    sock.on("error", () => done(false));
  });
}

// ---------- Tes koneksi bertahap ----------
function testPlan(site) {
  const virt = parseCidr(site.virtualSubnet);
  const real = parseCidr(site.realSubnet);
  const steps = isWg(site)
    ? [
        { key: "wg-hs", label: "Handshake WireGuard", desc: "MikroTik bertukar kunci dengan VPS (UDP)" },
        { key: "vpn", label: "Koneksi WireGuard", desc: `VPS menjangkau MikroTik di ${site.wgIp || "IP WireGuard router"}` },
      ]
    : isZt(site)
    ? [
        { key: "zt-join", label: "Router di jaringan ZeroTier", desc: "Router sudah bergabung dan disetujui di jaringan ZeroTier VPS" },
        { key: "vpn", label: "Koneksi ZeroTier", desc: `VPS menjangkau MikroTik di ${site.ztIp || "IP ZeroTier router"}` },
      ]
    : [
        { key: "vpn", label: "Koneksi VPN", desc: "MikroTik tersambung ke VPS lewat L2TP" },
        { key: "ping-mt", label: "Respons MikroTik", desc: `VPS menjangkau MikroTik di ${site.tunnelIp}` },
      ];
  steps.push(
    ...(site.netmap === false
      ? []
      : [
          { key: "route", label: "Jalur ke jaringan LAN", desc: `Route ${site.virtualSubnet} terpasang di VPS` },
          { key: "ping-gw", label: "Jaringan LAN", desc: `Gateway ${intToIp(virt.net + 1)} (asli ${intToIp(real.net + 1)}) terjangkau lewat NETMAP` },
        ]),
  );
  if (genieOn()) steps.push({ key: "genie", label: "Patch GenieACS", desc: `IP virtual ${site.virtualSubnet} dikenali GenieACS untuk Summon` });
  for (const f of site.forwards || []) {
    if (f.proto === "udp") continue;
    steps.push({ key: "fwd:" + f.id, label: `Remote ${f.label}`, desc: `Port ${f.publicPort} → ${fwdTarget(site, f)}:${f.targetPort}` });
  }
  return steps;
}
async function runTestStep(site, key, st) {
  const virt = parseCidr(site.virtualSubnet);
  const gw = intToIp(virt.net + 1);
  const zt = isZt(site);
  const wg = isWg(site);
  let iface = "";
  if (wg) {
    if (site.wgIp) {
      const p = await run("ping", ["-c", "2", "-W", "1", site.wgIp]);
      if (p.code === 0) iface = WG_IFACE;
    }
  } else if (zt) {
    if (site.ztIp) {
      const p = await run("ping", ["-c", "2", "-W", "1", site.ztIp]);
      if (p.code === 0) iface = (st.zt && st.zt.iface) || "zt";
    }
  } else {
    iface = (await onlinePeers())[site.tunnelIp] || "";
  }
  if (key === "zt-join") {
    if (!st.zt) return { ok: false, detail: "ZeroTier belum diatur di panel", hint: "Buka menu ZeroTier, pilih jaringan, lalu klik Hubungkan VPS." };
    if (!site.ztNode) return { ok: false, detail: "Router belum dipilih dari daftar yang bergabung", hint: "Pasang script MikroTik, lalu di tab Ringkasan klik Pilih router yang bergabung." };
    const m = await ztApi("GET", `/controller/network/${st.zt.nwid}/member/${site.ztNode}`);
    if (!m.ok) return { ok: false, detail: "Tidak bisa membaca data anggota ZeroTier: " + m.error };
    return m.json.authorized
      ? { ok: true, detail: `Node ${site.ztNode} disetujui · IP ${site.ztIp}` }
      : { ok: false, detail: `Node ${site.ztNode} belum disetujui`, hint: "Pilih ulang router ini di tab Ringkasan, atau setujui di menu ZeroTier." };
  }
  if (key === "wg-hs") {
    if (!st.wg) return { ok: false, detail: "WireGuard belum siap di VPS", hint: "Buka menu WireGuard di panel." };
    await wgPoll();
    const pv = WG_PEERS.get(site.wgPub);
    if (!pv) return { ok: false, detail: "Router belum terdaftar di WireGuard VPS", hint: "systemctl restart gerbangku" };
    if (!pv.handshake) {
      const pk = await wgUdpPackets(st.wg.port);
      if (pk === 0) return { ok: false, detail: `Belum ada paket WireGuard yang sampai ke VPS (UDP ${st.wg.port})`, hint: `Kemungkinan port UDP ${st.wg.port} diblokir firewall provider VPS. Buka port itu di panel provider, atau ganti port di WireGuard → Pengaturan (misalnya 443), lalu pasang ulang script.` };
      return { ok: false, detail: "Belum pernah handshake", hint: pk ? `Port UDP ${st.wg.port} terbuka (paket sampai ke VPS). Salin ulang script terbaru dari panel dan tempel di MikroTik; kunci di router mungkin tidak cocok.` : `Pasang script MikroTik, lalu pastikan port UDP ${st.wg.port} terbuka di firewall provider VPS dan MikroTik punya internet.` };
    }
    const ago = Math.round((Date.now() - pv.handshake) / 1000);
    return ago < 180 ? { ok: true, detail: `Handshake ${ago} detik lalu${pv.endpoint ? " dari " + pv.endpoint : ""}` } : { ok: false, detail: `Handshake terakhir ${fmtDur(ago * 1000)} lalu`, hint: `MikroTik tidak lagi tersambung. Cek internet MikroTik dan port UDP ${st.wg.port} di firewall provider VPS.` };
  }
  if (key === "vpn") {
    if (iface) return { ok: true, detail: wg ? `MikroTik membalas lewat WireGuard (${site.wgIp})` : zt ? `MikroTik membalas lewat ZeroTier (${site.ztIp})` : `Tersambung lewat ${iface}` };
    if (wg) return { ok: false, detail: `MikroTik ${site.wgIp || ""} tidak membalas`, hint: "Pastikan script WireGuard terpasang dan firewall MikroTik tidak memblokir ping dari gbk-wg." };
    if (zt) return { ok: false, detail: site.ztIp ? `MikroTik ${site.ztIp} tidak membalas` : "Router belum punya IP ZeroTier", hint: "Pastikan paket zerotier aktif di MikroTik, script sudah dipasang, dan router sudah dipilih di panel. Cek di Winbox → ZeroTier → status interface zt-acs." };
    return site.installedAt
      ? { ok: false, detail: "MikroTik belum tersambung ke VPS", hint: "Pastikan script MikroTik sudah dipasang, MikroTik punya internet, dan alamat VPS di Pengaturan benar." }
      : { ok: false, detail: "Router ini belum pernah tersambung (menunggu pemasangan)", hint: "Salin script dari tab Script MikroTik, tempel di Winbox → New Terminal, lalu tes lagi." };
  }
  if (key === "ping-mt") {
    const r = await run("ping", ["-c", "2", "-W", "1", site.tunnelIp]);
    if (r.code === -2) return { ok: null, detail: "Dilewati: perintah ping tidak ada di VPS", hint: "Pasang dengan: apt install iputils-ping" };
    return r.code === 0 ? { ok: true, detail: "MikroTik membalas" } : { ok: false, detail: "MikroTik tidak membalas", hint: "Cek apakah firewall MikroTik memblokir ping dari gbk-l2tp." };
  }
  if (key === "route") {
    const r = await run("ip", ["route", "get", gw]);
    const m = r.out.match(/dev\s+(\S+)/);
    const dev = m ? m[1] : "";
    const okr = wg ? dev === WG_IFACE : zt ? /^zt/.test(dev) : !!iface && dev === iface;
    if (okr) return { ok: true, detail: `Lewat ${dev}` };
    if (wg) return { ok: false, detail: "Route belum terpasang", hint: "Route dipasang otomatis oleh panel. Restart panel: systemctl restart gerbangku" };
    return zt
      ? { ok: false, detail: "Route belum terpasang", hint: "Route dipasang otomatis oleh ZeroTier setelah router dipilih di panel. Tunggu 1 menit, atau cek rute jaringan di menu ZeroTier." }
      : { ok: false, detail: "Route belum terpasang", hint: "Route dipasang otomatis saat VPN tersambung. Sambungkan ulang L2TP di MikroTik." };
  }
  if (key === "ping-gw") {
    const r = await run("ping", ["-c", "2", "-W", "1", gw]);
    if (r.code === -2) return { ok: null, detail: "Dilewati: perintah ping tidak ada di VPS" };
    return r.code === 0
      ? { ok: true, detail: "Gateway membalas, NETMAP bekerja" }
      : { ok: false, detail: "Gateway tidak membalas", hint: "Pastikan bagian NETMAP di script MikroTik terpasang. Jika gateway ONT bukan alamat .1, langkah ini boleh diabaikan." };
  }
  if (key === "genie") {
    const g = insideGenie(site.virtualSubnet, st.genieCidr);
    if (g === null) return { ok: null, detail: "Dilewati: GenieACS tidak ada di VPS ini" };
    return g
      ? { ok: true, detail: `Termasuk rentang ${st.genieCidr}` }
      : { ok: false, detail: `Di luar rentang patch (${st.genieCidr || "kosong"})`, hint: "Panel memperbarui rentang ini otomatis. Buka menu GenieACS untuk melihat statusnya, atau restart panel: systemctl restart gerbangku" };
  }
  if (key.startsWith("fwd:")) {
    const f = (site.forwards || []).find((x) => "fwd:" + x.id === key);
    if (!f) return { ok: null, detail: "Port forwarding tidak ditemukan" };
    const tip = fwdTarget(site, f);
    const okp = await tcpCheck(tip, f.targetPort);
    return okp
      ? { ok: true, detail: `${tip}:${f.targetPort} menjawab` }
      : { ok: false, detail: `${tip}:${f.targetPort} tidak menjawab`, hint: "Pastikan layanan aktif di perangkat tujuan dan script MikroTik terbaru sudah dipasang." };
  }
  return { ok: null, detail: "Tidak dikenal" };
}

// =====================================================================
//  GenieACS: status layanan, patch, dan ONT per router (hanya baca)
// =====================================================================
// Alamat NBI GenieACS di VPS ini
function nbiBase() {
  if (NBI_URL) return NBI_URL.replace(/\/$/, "");
  return `http://127.0.0.1:${readGenieEnv("GENIEACS_NBI_PORT") || "7557"}`;
}
function readGenieEnv(key) {
  try {
    const m = fs.readFileSync(GENIE_ENV, "utf8").match(new RegExp("^" + key + "=(.*)$", "m"));
    return m ? m[1].trim() : "";
  } catch (e) {
    return null;
  }
}
// GenieACS terpasang di VPS ini (lewat aplikasi ACSPro / GenieACS)
function genieOn() {
  return fs.existsSync(ROOT + "/etc/systemd/system/genieacs-cwmp.service") || fs.existsSync(ROOT + "/lib/systemd/system/genieacs-cwmp.service");
}
// URL ACS untuk ONT (lewat VPN); kosong bila GenieACS belum dipasang
function acsUrlOf(st) {
  return genieOn() ? `http://${st.tun.local}:${readGenieEnv("GENIEACS_CWMP_PORT") || ACS_PORT}` : "";
}
function genieVersion() {
  for (const p of ["/opt/genieacs-app/package.json", "/usr/lib/node_modules/genieacs/package.json", "/usr/local/lib/node_modules/genieacs/package.json"]) {
    const j = readJson(ROOT + p, null);
    if (j && j.version) return j.version + (p.startsWith("/opt/genieacs-app") ? " (patch IP virtual)" : "");
  }
  return "";
}
function crHost(doc) {
  const get = (o, path) => path.split(".").reduce((a, k) => (a && a[k] !== undefined ? a[k] : undefined), o);
  const v = get(doc, "InternetGatewayDevice.ManagementServer.ConnectionRequestURL._value") || get(doc, "Device.ManagementServer.ConnectionRequestURL._value") || "";
  const m = String(v).match(/^[a-z]+:\/\/(?:[^@/]*@)?([0-9.]+)/i);
  return m ? m[1] : "";
}
let GENIE_CACHE = { t: 0, data: null };
// ---------- Akun GenieACS UI: dibaca/diubah langsung di MongoDB (koleksi users) ----------
// Hash sama dengan GenieACS: pbkdf2-sha512, 10000 putaran, 128 byte, salt 64 byte hex.
const GENIE_ADMIN_PERMS = ["devices", "faults", "files", "presets", "provisions", "config", "permissions", "users", "virtualParameters"];
function mongoShell() {
  if (process.env.GERBANGKU_MONGOSH) return process.env.GERBANGKU_MONGOSH; // hanya untuk pengujian
  for (const b of ["mongosh", "mongo"]) for (const d of ["/usr/bin/", "/usr/local/bin/", "/bin/"]) if (fs.existsSync(ROOT + d + b)) return d + b;
  return "";
}
function genieMongoUrl() {
  return readGenieEnv("GENIEACS_MONGODB_CONNECTION_URL") || "mongodb://127.0.0.1/genieacs";
}
async function genieMongo(js) {
  const sh = mongoShell();
  if (!sh) return { error: "Shell MongoDB (mongosh/mongo) tidak ditemukan di VPS." };
  const r = await run(sh, ["--quiet", "--norc", genieMongoUrl(), "--eval", js], 20000);
  if (r.code !== 0) return { error: (r.err || r.out || "MongoDB menolak perintah").trim().split("\n").slice(-2).join(" ") };
  const line = r.out.trim().split("\n").filter((l) => l.startsWith("@@")).pop();
  if (!line) return { error: "Jawaban MongoDB tidak dikenali" };
  try { return { json: JSON.parse(line.slice(2)) }; } catch (e) { return { error: "Jawaban MongoDB tidak dikenali" }; }
}
async function genieUsers() {
  const r = await genieMongo(`print("@@" + JSON.stringify(db.users.find({}, { _id: 1, roles: 1 }).toArray().map(function (u) { return { username: u._id, roles: String(u.roles || "") }; })))`);
  return r.error ? { error: r.error } : { users: r.json };
}
async function genieSetPassword(username, pw, create) {
  const salt = crypto.randomBytes(64).toString("hex");
  const hash = crypto.pbkdf2Sync(pw, salt, 10000, 128, "sha512").toString("hex");
  const U = JSON.stringify(username), H = JSON.stringify(hash), S = JSON.stringify(salt);
  const perms = JSON.stringify(GENIE_ADMIN_PERMS.map((r) => ({ _id: `admin:${r}:3`, role: "admin", resource: r, access: 3, validate: "true" })));
  const js = create
    ? `if (db.users.countDocuments({ _id: ${U} })) { print("@@" + JSON.stringify({ exists: true })); } else {
         db.users.insertOne({ _id: ${U}, password: ${H}, salt: ${S}, roles: "admin" });
         if (!db.permissions.countDocuments({ role: "admin" })) ${perms}.forEach(function (p) { db.permissions.updateOne({ _id: p._id }, { $set: p }, { upsert: true }); });
         db.cache.deleteMany({ _id: "ui-local-cache-hash" }); print("@@" + JSON.stringify({ ok: true })); }`
    : `var r = db.users.updateOne({ _id: ${U} }, { $set: { password: ${H}, salt: ${S} } });
       db.cache.deleteMany({ _id: "ui-local-cache-hash" }); print("@@" + JSON.stringify({ ok: r.matchedCount > 0 }));`;
  const r = await genieMongo(js);
  if (r.error) return { error: r.error };
  if (r.json.exists) return { error: `Akun ${username} sudah ada.` };
  if (!r.json.ok) return { error: `Akun ${username} tidak ditemukan.` };
  return { ok: true };
}
async function genieDevices() {
  if (GENIE_CACHE.data && Date.now() - GENIE_CACHE.t < 60000) return GENIE_CACHE.data;
  const port = readGenieEnv("GENIEACS_NBI_PORT") || "7557";
  const base = NBI_URL || `http://127.0.0.1:${port}`;
  const proj = ["_id", "_lastInform", "_lastBoot", "_deviceId._SerialNumber", "_deviceId._ProductClass", "_deviceId._OUI", ...["InternetGatewayDevice", "Device"].flatMap((r) => ["ConnectionRequestURL", "PeriodicInformInterval", "PeriodicInformEnable"].map((k) => `${r}.ManagementServer.${k}`))].join(",");
  const r = await httpJson("GET", `${base}/devices/?projection=${encodeURIComponent(proj)}`, null, null, 20000);
  if (r.status !== 200 || !Array.isArray(r.json)) {
    return { error: r.status === 0 ? `GenieACS NBI tidak menjawab (${r.error})` : `GenieACS NBI menolak (HTTP ${r.status})` };
  }
  const mv = (doc, k) => { const a = (((doc.InternetGatewayDevice || {}).ManagementServer || {})[k] || ((doc.Device || {}).ManagementServer || {})[k] || {})._value; return a === undefined ? null : a; };
  const data = {
    devices: r.json.map((d) => {
      const iv = parseInt(mv(d, "PeriodicInformInterval"), 10);
      const en = mv(d, "PeriodicInformEnable");
      const di = d._deviceId || {};
      return { id: d._id, sn: di._SerialNumber || "", pc: di._ProductClass || "", oui: di._OUI || "", last: d._lastInform ? Date.parse(d._lastInform) : 0, ip: crHost(d), iv: iv > 0 ? iv : 0, en: en === null ? null : en === true || en === "true" || en === 1 || en === "1" };
    }),
  };
  GENIE_CACHE = { t: Date.now(), data };
  return data;
}
async function genieStatus(d) {
  const st = settings(d);
  const services = [];
  for (const [unit, label] of GENIE_UNITS) {
    const r = await run("systemctl", ["is-active", unit]);
    const out = r.out.trim();
    services.push({ unit, label, active: r.code === 0 && (out === "" || out === "active"), state: out || (r.code === 0 ? "active" : "tidak ada") });
  }
  const dev = await genieDevices();
  const now = Date.now();
  const HOUR = 3600 * 1000;
  const per = d.sites.map((s) => ({ id: s.id, name: s.name, transport: trOf(s), virtualSubnet: s.virtualSubnet, total: 0, active: 0, last: 0 }));
  const other = { total: 0, active: 0, last: 0 };
  let total = 0;
  let active = 0;
  if (!dev.error) {
    const subs = d.sites.map((s) => parseCidr(s.virtualSubnet));
    for (const x of dev.devices) {
      total++;
      const on = x.last && now - x.last < HOUR;
      if (on) active++;
      const i = x.ip ? subs.findIndex((c) => inSubnet(x.ip, c)) : -1;
      const row = i >= 0 ? per[i] : other;
      row.total++;
      if (on) row.active++;
      if (x.last > row.last) row.last = x.last;
    }
  }
  // Kesehatan inform: ONT yang lama tidak melapor biasanya karena interval inform berkala panjang/mati
  const inform = { total: 0, fast: 0, slow: 0, off: 0, unknown: 0, recent: 0, stale: 0, intervals: {} };
  if (!dev.error) {
    for (const x of dev.devices) {
      inform.total++;
      if (x.en === false) inform.off++;
      else if (!x.iv) inform.unknown++;
      else if (x.iv <= 300) inform.fast++;
      else inform.slow++;
      if (x.iv) inform.intervals[x.iv] = (inform.intervals[x.iv] || 0) + 1;
      if (x.last && now - x.last < 5 * 60e3) inform.recent++;
      const lim = x.en !== false && x.iv ? x.iv * 2000 + 120e3 : 3600e3;
      if (!x.last || now - x.last > lim) inform.stale++;
    }
  }
  const cidr = st.genieCidr;
  return {
    inform,
    installed: cidr !== null || services.some((x) => x.active),
    version: genieVersion(),
    services,
    patch: { cidr, patched: geniePatched(), ranges: genieRanges(d), synced: cidr === genieRanges(d).value, active: cidr !== null && !!cidr && geniePatched(), outside: d.sites.filter((s) => insideGenie(s.virtualSubnet, cidr) === false).map((s) => ({ id: s.id, name: s.name, virtualSubnet: s.virtualSubnet })) },
    url: genieUrl(d, st.publicIp),
    urlManual: (d.settings && d.settings.genieUrl) || "",
    subdomain: (d.settings && d.settings.subdomains && d.settings.subdomains.acs && d.settings.subdomains.acs.host) || "",
    acsUrl: acsUrlOf(st),
    devicesError: dev.error || "",
    totals: { total, active, idle: total - active, other: other.total },
    perRouter: per,
    other,
    cachedAt: GENIE_CACHE.t,
  };
}

// =====================================================================
//  ZeroTier: controller lokal di VPS (zerotier-one), dikelola langsung dari panel
// =====================================================================
function ztToken() {
  try {
    return fs.readFileSync(ZT_TOKEN_FILE, "utf8").trim();
  } catch (e) {
    return "";
  }
}
async function ztApi(method, p, body) {
  const token = ztToken();
  if (!token) return { ok: false, error: "ZeroTier belum terpasang di VPS (authtoken.secret tidak ada)", missing: true };
  const r = await httpJson(method, ZT_API + p, body, { "X-ZT1-Auth": token }, 10000);
  if (r.status >= 200 && r.status < 300) return { ok: true, json: r.json || {} };
  if (r.status === 0) return { ok: false, error: `Layanan zerotier-one tidak menjawab (${r.error})` };
  return { ok: false, error: `ZeroTier menolak (HTTP ${r.status})`, status: r.status };
}
function ztCfg(d) {
  const z = d && d.settings && d.settings.zt;
  return z && z.nwid ? z : null;
}
function ztSubnetOf(cfg) {
  const cands = [];
  for (const r of (cfg && cfg.routes) || []) {
    if (r.via) continue;
    const c = parseCidr(r.target);
    if (c && c.prefix >= 8) cands.push(c);
  }
  // Jika rentang diganti dan route lama masih ada, pakai route yang memuat pool IP aktif
  const pool = ((cfg && cfg.ipAssignmentPools) || [])[0];
  if (pool && pool.ipRangeStart) {
    const hit = cands.find((c) => inSubnet(pool.ipRangeStart, c));
    if (hit) return hit;
  }
  return cands[0] || null;
}
async function ztMemberIps(nwid) {
  const list = await ztApi("GET", `/controller/network/${nwid}/member`);
  if (!list.ok) return { error: list.error };
  const ids = Object.keys(list.json || {});
  const members = {};
  await Promise.all(
    ids.map(async (id) => {
      const m = await ztApi("GET", `/controller/network/${nwid}/member/${id}`);
      if (m.ok) members[id] = m.json;
    }),
  );
  return { members };
}
function ztFreeIp(sub, used, start) {
  for (let n = sub.net + start; n < sub.net + sub.size - 1; n++) {
    const ip = intToIp(n);
    if (!used.has(ip)) return ip;
  }
  return null;
}
function ztConflict(d, sub) {
  const T = tun(d);
  if (overlap(sub, T.cidr)) return `Bentrok dengan jaringan VPN L2TP ${T.net}.`;
  if (overlap(sub, vcfg(d).block)) return `Bentrok dengan rentang IP virtual ${vcfg(d).blockText}.`;
  if (overlap(sub, parseCidr("172.17.0.0/16"))) return "Bentrok dengan jaringan Docker 172.17.0.0/16.";
  const wc = wgCfg(d);
  if (wc && overlap(sub, parseCidr(wc.subnet))) return `Bentrok dengan jaringan WireGuard ${wc.subnet}.`;
  for (const o of d.sites) {
    if (overlap(sub, parseCidr(o.realSubnet))) return `Bentrok dengan LAN router "${o.name}" (${o.realSubnet}).`;
    if (overlap(sub, parseCidr(o.virtualSubnet))) return `Bentrok dengan IP virtual router "${o.name}" (${o.virtualSubnet}).`;
  }
  return null;
}
// Jaringan yang sedang dikelola: jaringan panel (aktif) atau jaringan lain di controller
async function ztTarget(d, nwid) {
  const a = ztCfg(d);
  nwid = String(nwid || "").trim().toLowerCase();
  if (!nwid || (a && a.nwid === nwid)) return a ? Object.assign({}, a, { active: true }) : null;
  if (!/^[0-9a-f]{16}$/.test(nwid)) return null;
  const cn = await ztApi("GET", `/controller/network/${nwid}`);
  if (!cn.ok) return null;
  const st = await ztApi("GET", "/status");
  const sub = ztSubnetOf(cn.json);
  return { active: false, nwid, name: cn.json.name || "", subnet: sub ? sub.text : "", vpsNode: st.ok ? st.json.address : "", vpsIp: "", managedRoutes: [] };
}
// Status ZeroTier untuk halaman ZeroTier (view: Network ID yang sedang dibuka)
async function ztStatus(d, view) {
  const st = await ztApi("GET", "/status");
  if (!st.ok) return { installed: false, error: st.error, missing: !!st.missing };
  const out = { installed: true, node: st.json.address, version: st.json.version, online: !!st.json.online, networks: [], current: null, ztnet: fs.existsSync(ZTNET_DIR + "/server.js") || fs.existsSync(ZTNET_DIR + "/.env") };
  const nets = await ztApi("GET", "/controller/network");
  if (nets.ok) {
    for (const nwid of nets.json || []) {
      const n = await ztApi("GET", `/controller/network/${nwid}`);
      if (!n.ok) continue;
      const sub = ztSubnetOf(n.json);
      const ml = await ztApi("GET", `/controller/network/${nwid}/member`);
      const cur0 = ztCfg(d);
      out.networks.push({
        nwid,
        name: n.json.name || "",
        subnet: sub ? sub.text : "",
        private: n.json.private !== false,
        members: ml.ok ? Object.keys(ml.json || {}).length : 0,
        current: !!(cur0 && cur0.nwid === nwid),
        conflict: sub ? (cur0 && cur0.nwid === nwid ? null : ztConflict(d, sub)) : "Belum ada rentang IP",
      });
    }
  }
  // Saran rentang untuk jaringan baru: 172.27.x.0/24 pertama yang tidak bentrok
  const taken = out.networks.map((n) => parseCidr(n.subnet)).filter(Boolean);
  for (let i = 0; i < 256 && !out.suggest; i++) {
    const c = parseCidr(`172.27.${i}.0/24`);
    if (!ztConflict(d, c) && !taken.some((t) => overlap(t, c))) out.suggest = c.text;
  }
  const act = ztCfg(d);
  out.activeNwid = act ? act.nwid : "";
  let z = view ? await ztTarget(d, view) : null;
  if (!z && act) z = Object.assign({}, act, { active: true });
  if (z) {
    for (const n of out.networks) n.viewing = n.nwid === z.nwid;
    const j = z.active ? await ztApi("GET", `/network/${z.nwid}`) : { ok: false };
    const cn = await ztApi("GET", `/controller/network/${z.nwid}`);
    const pool = cn.ok ? (cn.json.ipAssignmentPools || [])[0] : null;
    out.current = Object.assign({}, z, {
      name: cn.ok ? cn.json.name || z.name : z.name,
      private: cn.ok ? cn.json.private !== false : true,
      poolStart: pool ? pool.ipRangeStart : "",
      poolEnd: pool ? pool.ipRangeEnd : "",
      routes: cn.ok ? (cn.json.routes || []).map((r) => ({ target: r.target, via: r.via || "", panel: !!(r.via && (z.managedRoutes || []).includes(r.target)) })) : [],
      dns: cn.ok && cn.json.dns ? { domain: cn.json.dns.domain || "", servers: cn.json.dns.servers || [] } : { domain: "", servers: [] },
      created: cn.ok ? cn.json.creationTime || null : null,
      active: z.active,
      subnet: z.active ? z.subnet : (cn.ok && ztSubnetOf(cn.json) ? ztSubnetOf(cn.json).text : ""),
      conflict: z.active ? null : ((out.networks.find((n) => n.nwid === z.nwid) || {}).conflict || null),
      status: z.active ? (j.ok ? j.json.status : "TIDAK TERGABUNG") : "TIDAK DIPAKAI",
      iface: z.active ? (j.ok ? j.json.portDeviceName || z.iface : "") : "",
      sites: z.active ? d.sites.filter(isZt).length : 0,
    });
    // Semua anggota jaringan: VPS, router panel, dan perangkat lain
    const mi = await ztMemberIps(z.nwid);
    const peers = await ztApi("GET", "/peer");
    const pmap = {};
    if (peers.ok) for (const p of peers.json || []) pmap[p.address] = p;
    out.members = [];
    const now = Date.now();
    for (const [id, m] of Object.entries(mi.members || {})) {
      const site = z.active ? d.sites.find((s) => s.ztNode === id) : null;
      const p = pmap[id];
      const paths = (p && p.paths) || [];
      const path = paths.find((x) => x.preferred) || paths.find((x) => x.active) || paths[0];
      const last = Math.max(0, ...paths.map((x) => x.lastReceive || 0));
      const meta = ztMetaOf(d, id);
      out.members.push({
        node: id,
        role: z.active && id === z.vpsNode ? "vps" : site ? "router" : "other",
        name: z.active && id === z.vpsNode ? "VPS (panel ini)" : site ? site.name : id === z.vpsNode ? meta.name || "VPS (controller)" : meta.name || "",
        note: meta.note || "",
        siteId: site ? site.id : "",
        authorized: !!m.authorized,
        ips: m.ipAssignments || [],
        online: z.active && id === z.vpsNode ? true : site ? !!ZT_ONLINE.get(site.id) : !!(last && now - last < 120000),
        physical: path ? String(path.address).split("/")[0] : "",
        latency: p && p.latency >= 0 ? p.latency : null,
        version: p && p.version && p.version !== "-1.-1.-1" ? p.version : "",
        lastSeen: last || null,
        created: m.creationTime || null,
      });
    }
    const order = { vps: 0, router: 1, other: 2 };
    out.members.sort((a, b) => order[a.role] - order[b.role] || (a.name || a.node).localeCompare(b.name || b.node));
  }
  return out;
}
// Rentang IP untuk jaringan ZeroTier: private, /16 sampai /29, tidak bentrok
function ztSubnetCheck(d, text, nwid) {
  const sub = parseCidr(text);
  if (!sub || !sub.aligned) return { error: "Rentang harus berupa alamat jaringan, contoh 172.27.0.0/24." };
  if (sub.prefix < 16 || sub.prefix > 29) return { error: "Ukuran rentang /16 sampai /29." };
  if (!isPrivateCidr(sub)) return { error: "Rentang harus IP private (10.x, 172.16-31.x, atau 192.168.x)." };
  const bad = ztConflict(d, sub);
  if (bad) return { error: bad };
  return { sub };
}
function ztPoolOf(sub, start, end) {
  const first = sub.net + 1, last = sub.net + sub.size - 2;
  if (!start && !end) return { start: intToIp(first), end: intToIp(last) };
  const a = ipToInt(String(start || "").trim()), b = ipToInt(String(end || "").trim());
  if (a === null || b === null) return { error: "Awal dan akhir pool harus alamat IP." };
  if (a < first || b > last || a > b) return { error: `Pool harus di dalam ${intToIp(first)} - ${intToIp(last)}, dan awal tidak lebih besar dari akhir.` };
  return { start: intToIp(a), end: intToIp(b) };
}
async function ztCreateNetwork(d, body) {
  const name = String(body.name || "").trim();
  if (!/^[\w .-]{1,64}$/.test(name)) return { error: "Nama jaringan 1-64 karakter: huruf, angka, spasi, titik, minus, atau garis bawah." };
  const chk = ztSubnetCheck(d, body.subnet);
  if (chk.error) return chk;
  const st = await ztApi("GET", "/status");
  if (!st.ok) return { error: st.error };
  const pool = ztPoolOf(chk.sub);
  const cfg = {
    name,
    private: body.private !== false,
    v4AssignMode: { zt: true },
    v6AssignMode: { zt: false, "6plane": false, rfc4193: false },
    ipAssignmentPools: [{ ipRangeStart: pool.start, ipRangeEnd: pool.end }],
    routes: [{ target: chk.sub.text, via: null }],
    enableBroadcast: true,
    mtu: 2800,
    multicastLimit: 32,
  };
  const r = await ztApi("POST", `/controller/network/${st.json.address}______`, cfg);
  if (!r.ok) return { error: "Controller ZeroTier menolak: " + r.error };
  const nwid = r.json.id || r.json.nwid;
  if (!/^[0-9a-f]{16}$/.test(nwid || "")) return { error: "Controller ZeroTier tidak mengembalikan Network ID." };
  return { ok: true, nwid, subnet: chk.sub.text };
}

// Hubungkan VPS ke jaringan ZeroTier: join, setujui diri sendiri, beri IP
async function ztUse(d, nwid) {
  if (!/^[0-9a-f]{16}$/.test(nwid)) return { error: "Network ID tidak valid." };
  const z = ztCfg(d);
  if (z && z.nwid !== nwid && d.sites.some(isZt)) return { error: "Masih ada router yang memakai ZeroTier. Pindahkan router itu ke L2TP atau hapus dulu." };
  const st = await ztApi("GET", "/status");
  if (!st.ok) return { error: st.error };
  const vpsNode = st.json.address;
  const n = await ztApi("GET", `/controller/network/${nwid}`);
  if (!n.ok) return { error: "Jaringan tidak ditemukan di controller VPS ini." };
  const sub = ztSubnetOf(n.json);
  if (!sub) return { error: "Jaringan ini belum punya rentang IP. Atur rentangnya dulu di menu ZeroTier (contoh 172.27.0.0/24)." };
  const bad = ztConflict(d, sub);
  if (bad) return { error: `Rentang IP jaringan ZeroTier ${sub.text} tidak bisa dipakai: ${bad} Ganti rentangnya dulu.` };
  const j = await ztApi("POST", `/network/${nwid}`, { allowManaged: true });
  if (!j.ok) return { error: "VPS gagal bergabung ke jaringan: " + j.error };
  const mi = await ztMemberIps(nwid);
  if (mi.error) return { error: mi.error };
  const used = new Set();
  for (const [id, m] of Object.entries(mi.members)) if (id !== vpsNode) for (const ip of m.ipAssignments || []) used.add(ip);
  const mine = ((mi.members[vpsNode] || {}).ipAssignments || []).find((ip) => inSubnet(ip, sub) && !used.has(ip));
  const vpsIp = mine || ztFreeIp(sub, used, 1);
  if (!vpsIp) return { error: "Rentang IP ZeroTier penuh." };
  const m = await ztApi("POST", `/controller/network/${nwid}/member/${vpsNode}`, { authorized: true, ipAssignments: [vpsIp] });
  if (!m.ok) return { error: "Gagal menyetujui VPS di jaringan: " + m.error };
  // Tunggu interface ZeroTier di VPS siap
  let iface = "";
  for (let i = 0; i < 15; i++) {
    const s2 = await ztApi("GET", `/network/${nwid}`);
    if (s2.ok && s2.json.status === "OK" && (s2.json.assignedAddresses || []).some((a) => a.startsWith(vpsIp + "/"))) {
      iface = s2.json.portDeviceName || "";
      break;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  d.settings = d.settings || {};
  d.settings.zt = { nwid, name: n.json.name || "", subnet: sub.text, vpsNode, vpsIp, iface, managedRoutes: (z && z.nwid === nwid && z.managedRoutes) || [] };
  return { ok: true, vpsIp, iface, subnet: sub.text, ready: !!iface };
}
// Nama & catatan perangkat ZeroTier disimpan di panel (controller ZeroTier tidak menyimpan nama perangkat)
function ztMeta(d) {
  d.ztMembers = d.ztMembers || {};
  return d.ztMembers;
}
function ztMetaOf(d, node) {
  return (d.ztMembers || {})[node] || {};
}
// ---- Pindahan dari ZTNET (sekali): baca nama dari database ZTNET lama ----
function ztnetDbUrl() {
  try {
    const t = fs.readFileSync(ZTNET_DIR + "/.env", "utf8");
    const m = t.match(/^DATABASE_URL=["']?([^"'\r\n]+)/m);
    return m ? m[1].replace(/\?.*$/, "") : ""; // psql tidak mengenal ?schema=public
  } catch (e) {
    return "";
  }
}
function psqlRows(url, sql) {
  return new Promise((resolve) => {
    execFile("psql", [url, "-X", "-A", "-t", "-F", "\t", "-c", sql], { timeout: 8000, cwd: "/" }, (err, stdout) => {
      if (err) return resolve(null);
      resolve(String(stdout).split("\n").filter(Boolean).map((l) => l.split("\t")));
    });
  });
}
async function ztnetImport(d) {
  const url = ztnetDbUrl();
  if (!url) return { error: "Database ZTNET tidak ditemukan (/opt/ztnet/.env)." };
  const rows = await psqlRows(url, "select id, nwid, coalesce(name,''), coalesce(description,'') from network_members where coalesce(deleted,false)=false");
  if (!rows) return { error: "Tidak bisa membaca database ZTNET (PostgreSQL mati?)." };
  const meta = ztMeta(d);
  let n = 0;
  for (const [id, , name, desc] of rows) {
    if (!/^[0-9a-f]{10}$/.test(id || "")) continue;
    const cur = meta[id] || {};
    const nm = (name || "").trim().slice(0, 64);
    const note = (desc || "").trim().slice(0, 200);
    if ((nm && !cur.name) || (note && !cur.note)) {
      meta[id] = Object.assign({}, cur, nm && !cur.name ? { name: nm } : {}, note && !cur.note ? { note } : {});
      n++;
    }
  }
  // Nama jaringan: ZTNET menyimpannya di databasenya sendiri; salin ke controller bila masih kosong
  let nets = 0;
  const nrows = (await psqlRows(url, "select nwid, coalesce(name,'') from network")) || [];
  for (const [nwid, name] of nrows) {
    if (!/^[0-9a-f]{16}$/.test(nwid || "") || !name) continue;
    const c = await ztApi("GET", `/controller/network/${nwid}`);
    if (c.ok && !c.json.name) {
      const r = await ztApi("POST", `/controller/network/${nwid}`, { name: name.slice(0, 64) });
      if (r.ok) nets++;
    }
  }
  return { ok: true, members: n, networks: nets };
}

// Periksa ulang jaringan ZeroTier: rentang IP bisa diganti setelah VPS dihubungkan.
// Tahap 1 (async): baca controller, setujui ulang IP yang perlu dipindah, hasilkan rencana.
async function ztCheck(d) {
  const z = ztCfg(d);
  if (!z) return null;
  const n = await ztApi("GET", `/controller/network/${z.nwid}`);
  if (!n.ok) return { error: n.status === 404 ? "Jaringan ZeroTier tidak ada lagi di controller VPS (mungkin sudah dihapus)." : n.error };
  const sub = ztSubnetOf(n.json);
  if (!sub) return { error: "Jaringan ZeroTier tidak punya rentang IP. Atur rentangnya di menu ZeroTier." };
  if (sub.text !== z.subnet) {
    const bad = ztConflict(d, sub);
    if (bad) return { error: `Rentang baru ${sub.text} tidak bisa dipakai: ${bad} Ganti rentangnya di menu ZeroTier.` };
  }
  const mi = await ztMemberIps(z.nwid);
  if (mi.error) return { error: mi.error };
  const M = mi.members;
  const ipsOf = (id) => ((M[id] || {}).ipAssignments || []).filter((ip) => inSubnet(ip, sub));
  const plan = { nwid: z.nwid, name: n.json.name || z.name || "", subnet: sub.text, oldSubnet: z.subnet, vpsIp: z.vpsIp, oldVpsIp: z.vpsIp, sites: {} };
  // Semua IP yang sedang dipakai anggota (untuk mencari IP kosong)
  const used = new Set();
  for (const id of Object.keys(M)) for (const ip of ipsOf(id)) used.add(ip);
  const take = async (node, keep, start) => {
    const mine = ipsOf(node);
    let ip = keep && inSubnet(keep, sub) && (mine.includes(keep) || !used.has(keep)) ? keep : mine[0] || "";
    if (!ip) ip = ztFreeIp(sub, used, start);
    if (!ip) return "";
    used.add(ip);
    const cur = (M[node] || {}).ipAssignments || [];
    // Hanya IP yang disesuaikan. Status izin (authorized) dibiarkan: router yang
    // sengaja diblokir tidak disetujui ulang oleh panel.
    if (!(cur.length === 1 && cur[0] === ip)) {
      const r = await ztApi("POST", `/controller/network/${z.nwid}/member/${node}`, { ipAssignments: [ip] });
      if (!r.ok) return "";
    }
    return ip;
  };
  const vip = await take(z.vpsNode, z.vpsIp, 1);
  if (!vip) return { error: `Gagal memberi IP VPS di rentang ${sub.text}.` };
  plan.vpsIp = vip;
  for (const st of d.sites.filter((x) => isZt(x) && x.ztNode)) {
    const ip = await take(st.ztNode, st.ztIp, 10);
    if (ip && ip !== st.ztIp) plan.sites[st.id] = ip;
  }
  // Perangkat lain yang punya IP di luar rentang (mis. setelah rentang diganti) ikut dipindah
  const bound = new Set(d.sites.map((x) => x.ztNode).filter(Boolean));
  for (const id of Object.keys(M)) {
    if (id === z.vpsNode || bound.has(id)) continue;
    if (!((M[id] || {}).ipAssignments || []).length || ipsOf(id).length) continue;
    await take(id, "", 100);
  }
  const j = await ztApi("GET", `/network/${z.nwid}`);
  if (j.ok && j.json.portDeviceName) plan.iface = j.json.portDeviceName;
  return plan;
}
// Tahap 2 (sinkron): terapkan rencana ke data. Mengembalikan daftar perubahan.
function ztApplyCheck(d, plan) {
  const z = ztCfg(d);
  const out = { changed: false, notes: [] };
  if (!z || !plan) return out;
  if (plan.error) {
    if (z.checkError !== plan.error) { z.checkError = plan.error; out.changed = true; out.error = plan.error; }
    return out;
  }
  if (z.nwid !== plan.nwid) return out;
  if (z.checkError) { delete z.checkError; out.changed = true; }
  if (plan.name && z.name !== plan.name) { z.name = plan.name; out.changed = true; }
  if (plan.iface && z.iface !== plan.iface) { z.iface = plan.iface; out.changed = true; }
  if (z.subnet !== plan.subnet) { out.notes.push(`rentang ${z.subnet} → ${plan.subnet}`); z.subnet = plan.subnet; out.changed = true; }
  if (z.vpsIp !== plan.vpsIp) {
    out.notes.push(`IP VPS ${z.vpsIp} → ${plan.vpsIp}`);
    z.vpsIp = plan.vpsIp;
    out.changed = true;
    out.routes = true;
    // Gateway di script MikroTik berubah: tandai router ZeroTier agar script dipasang ulang
    for (const st of d.sites.filter((x) => isZt(x) && x.ztNode)) st.ztStale = true;
  }
  for (const [id, ip] of Object.entries(plan.sites)) {
    const st = d.sites.find((x) => x.id === id);
    if (!st || st.ztIp === ip) continue;
    out.notes.push(`${st.name} ${st.ztIp || "-"} → ${ip}`);
    st.ztIp = ip;
    out.changed = true;
    out.routes = true;
  }
  return out;
}
// Jalankan pemeriksaan lengkap dan simpan bila ada perubahan
async function ztRefresh(req) {
  const plan = await ztCheck(loadData());
  if (!plan) return { changed: false };
  const d = loadData(); // data terbaru, supaya tidak menimpa perubahan dari panel
  const r = ztApplyCheck(d, plan);
  if (!r.changed) return r;
  saveData(d);
  if (r.notes.length) logActivity(req || null, "Jaringan ZeroTier disesuaikan", r.notes.join(" · "));
  if (r.error) logActivity(req || null, "Jaringan ZeroTier bermasalah", r.error);
  if (r.routes) {
    const d2 = loadData();
    const sr = await syncZtRoutes(d2);
    if (sr.error) console.error("Sinkron route ZeroTier gagal:", sr.error);
    saveData(d2);
    await applyFirewall(d2);
    await ztPingAll(d2);
  }
  return r;
}

// Managed route ZeroTier: subnet virtual tiap router -> IP ZeroTier router
async function syncZtRoutes(d) {
  const z = ztCfg(d);
  if (!z) return { ok: true };
  const n = await ztApi("GET", `/controller/network/${z.nwid}`);
  if (!n.ok) return { error: n.error };
  const mine = new Set(z.managedRoutes || []);
  const want = d.sites.filter((s) => isZt(s) && s.ztIp).map((s) => ({ target: s.virtualSubnet, via: s.ztIp }));
  // Route ke URL ACS (IP .1 jaringan VPN) lewat VPS, dibagikan ke semua anggota.
  // Router tetap tersambung walaupun IP ZeroTier VPS berubah.
  if (z.vpsIp) want.push({ target: `${tun(d).local}/32`, via: z.vpsIp });
  const wantT = new Set(want.map((r) => r.target));
  const keep = (n.json.routes || []).filter((r) => !(r.via && (mine.has(r.target) || wantT.has(r.target))));
  const routes = keep.concat(want);
  const key = (rs) => JSON.stringify(rs.map((r) => `${r.target}>${r.via || ""}`).sort());
  if (key(routes) !== key(n.json.routes || [])) {
    const r = await ztApi("POST", `/controller/network/${z.nwid}`, { routes });
    if (!r.ok) return { error: r.error };
  }
  z.managedRoutes = want.map((r) => r.target);
  return { ok: true };
}
// Anggota jaringan yang belum dipakai router mana pun (untuk dipilih)
async function ztPending(d) {
  const z = ztCfg(d);
  if (!z) return { error: "ZeroTier belum diatur." };
  const mi = await ztMemberIps(z.nwid);
  if (mi.error) return { error: mi.error };
  const bound = new Set(d.sites.map((s) => s.ztNode).filter(Boolean));
  const peers = await ztApi("GET", "/peer");
  const pmap = {};
  if (peers.ok) for (const p of peers.json || []) pmap[p.address] = p;
  const list = [];
  for (const [id, m] of Object.entries(mi.members)) {
    if (id === z.vpsNode || bound.has(id)) continue;
    const p = pmap[id];
    const path = p && (p.paths || []).find((x) => x.active || x.preferred);
    list.push({ node: id, name: ztMetaOf(d, id).name || "", authorized: !!m.authorized, ips: m.ipAssignments || [], seen: !!p, physical: path ? String(path.address).split("/")[0] : "", latency: p ? p.latency : null });
  }
  list.sort((a, b) => Number(b.seen) - Number(a.seen) || Number(a.authorized) - Number(b.authorized) || (a.name || a.node).localeCompare(b.name || b.node));
  return { list };
}
// Pasangkan router dengan anggota ZeroTier: setujui + beri IP + route
async function ztBind(d, site, node) {
  const z = ztCfg(d);
  if (z && z.checkError) return { error: z.checkError };
  if (!z) return { error: "ZeroTier belum diatur." };
  node = String(node || "").trim().toLowerCase();
  if (!/^[0-9a-f]{10}$/.test(node)) return { error: "Node ID ZeroTier harus 10 karakter (0-9, a-f)." };
  if (node === z.vpsNode) return { error: "Itu node ID VPS sendiri, bukan router." };
  const other = d.sites.find((s) => s !== site && s.ztNode === node);
  if (other) return { error: `Node ${node} sudah dipakai router "${other.name}".` };
  const mi = await ztMemberIps(z.nwid);
  if (mi.error) return { error: mi.error };
  const sub = parseCidr(z.subnet);
  const used = new Set();
  for (const [id, m] of Object.entries(mi.members)) if (id !== node) for (const ip of m.ipAssignments || []) used.add(ip);
  const cur = ((mi.members[node] || {}).ipAssignments || []).find((ip) => inSubnet(ip, sub) && !used.has(ip));
  const ip = cur || ztFreeIp(sub, used, 10);
  if (!ip) return { error: "Rentang IP ZeroTier penuh." };
  const m = await ztApi("POST", `/controller/network/${z.nwid}/member/${node}`, { authorized: true, ipAssignments: [ip] });
  if (!m.ok) return { error: "Gagal menyetujui router: " + m.error };
  if (site.ztNode && site.ztNode !== node) await ztApi("POST", `/controller/network/${z.nwid}/member/${site.ztNode}`, { authorized: false });
  site.ztNode = node;
  site.ztIp = ip;
  const r = await syncZtRoutes(d);
  if (r.error) return { error: "Router disetujui, tetapi route gagal dipasang: " + r.error };
  return { ok: true, ip };
}
async function ztUnbind(d, site) {
  const z = ztCfg(d);
  if (z && site.ztNode) await ztApi("POST", `/controller/network/${z.nwid}/member/${site.ztNode}`, { authorized: false });
  site.ztNode = "";
  site.ztIp = "";
  delete site.ztStale;
}
// =====================================================================
//  WireGuard: jalur VPN ketiga (aplikasi sistem). Kunci dibuat panel, konfigurasi /etc/wireguard/wg0.conf
// =====================================================================
function wgKeypair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("x25519");
  const b64 = (u) => Buffer.from(u, "base64url").toString("base64");
  return { priv: b64(privateKey.export({ format: "jwk" }).d), pub: b64(publicKey.export({ format: "jwk" }).x) };
}
// WireGuard memakai jaringan VPN yang sama dengan L2TP: IP router = IP tetap VPN router itu
function wgCfg(d) {
  const w = d && d.settings && d.settings.wg;
  if (!(w && w.pub && addonInstalled(d, "wireguard"))) return null;
  const T = tun(d);
  return Object.assign({}, w, { subnet: T.net, vpsIp: T.local });
}
function wgAllocIp(d, site) {
  return site.tunnelIp || null;
}
// ---------- Perangkat WireGuard (HP, laptop, PC) ----------
// Hanya untuk remote: lalu lintas ke jaringan VPN dan IP virtual saja yang lewat VPS (split tunnel).
// Tersambung ke VPN berarti bisa membuka semua router.
function devAllocIp(d, except) {
  const T = tun(d);
  const used = new Set((d.devices || []).filter((x) => x !== except).map((x) => x.ip));
  for (let n = T.devFirst; n <= T.devLast; n++) if (!used.has(intToIp(n))) return intToIp(n);
  return null;
}
function devAllowed(d) {
  const list = [vcfg(d).blockText];
  const z = ztCfg(d);
  if (z && z.subnet) list.push(z.subnet);
  return list;
}
function devConf(d, x) {
  const w = wgCfg(d) || {};
  const st = settings(d);
  return [
    `[Interface]`,
    `PrivateKey = ${x.priv}`,
    `Address = ${x.ip}/32`,
    ``,
    `[Peer]`,
    `PublicKey = ${w.pub || ""}`,
    `Endpoint = ${st.publicIp || "IP_PUBLIK_VPS"}:${w.port || 51820}`,
    `AllowedIPs = ${devAllowed(d).join(", ")}`,
    `PersistentKeepalive = 25`,
    ``,
  ].join("\n");
}
function devView(d, x) {
  return Object.assign({ id: x.id, name: x.name, ip: x.ip, pub: x.pub, createdAt: x.createdAt, stale: !!x.stale }, wgPeerView({ wgPub: x.pub }));
}
function devName(d, raw, except) {
  const name = String(raw || "").trim().replace(/\s+/g, " ");
  if (name.length < 2 || name.length > 40) return { error: "Nama perangkat 2-40 karakter." };
  if ((d.devices || []).some((x) => x !== except && x.name.toLowerCase() === name.toLowerCase())) return { error: "Nama perangkat sudah dipakai." };
  return { name };
}
// Siapkan router untuk WireGuard: kunci + IP
function wgPrepare(d, site) {
  if (!site.wgPriv || !site.wgPub) Object.assign(site, (({ priv, pub }) => ({ wgPriv: priv, wgPub: pub }))(wgKeypair()));
  const ip = wgAllocIp(d, site);
  if (!ip) return { error: "Router belum punya IP VPN." };
  site.wgIp = ip;
  return { ok: true };
}
function wgConfText(d) {
  const w = wgCfg(d);
  const pre = 32;
  const peers = d.sites.filter((s) => isWg(s) && s.wgPub && s.wgIp);
  const head = (full) =>
    [`# Dibuat otomatis oleh Gerbangku - jangan diedit manual.`, `[Interface]`, ...(full ? [`Address = ${w.vpsIp}/${pre}`, `Table = off`] : []), `ListenPort = ${w.port}`, `PrivateKey = ${w.priv}`].join("\n");
  const body = peers.map((s) => `\n# ${s.name.replace(/[^\w .-]/g, "")}\n[Peer]\nPublicKey = ${s.wgPub}\nAllowedIPs = ${s.wgIp}/32, ${s.virtualSubnet}`).concat((d.devices || []).map((x) => `\n# Perangkat: ${x.name.replace(/[^\w .-]/g, "")}\n[Peer]\nPublicKey = ${x.pub}\nAllowedIPs = ${x.ip}/32`)).join("\n");
  return { full: head(true) + "\n" + body + "\n", sync: head(false) + "\n" + body + "\n" };
}
// Terapkan konfigurasi tanpa memutus router lain (wg syncconf), route IP virtual, port UDP di firewall
async function wgApply(d) {
  const w = wgCfg(d);
  if (!w) return { ok: true };
  const t = wgConfText(d);
  fs.mkdirSync(WG_DIR, { recursive: true, mode: 0o700 });
  writeIfChanged(WG_CONF, t.full);
  try { fs.chmodSync(WG_CONF, 0o600); } catch (e) { /* abaikan */ }
  const up = (await run("wg", ["show", WG_IFACE, "public-key"])).code === 0;
  if (!up) {
    const r = await run("systemctl", ["enable", "--now", `wg-quick@${WG_IFACE}`], 30000);
    if (r.code !== 0) return { error: "wg-quick gagal menyala: " + r.out.trim().split("\n").pop() };
  } else {
    const tmp = WG_DIR + "/." + WG_IFACE + ".sync";
    fs.writeFileSync(tmp, t.sync, { mode: 0o600 });
    const r = await run("wg", ["syncconf", WG_IFACE, tmp]);
    try { fs.unlinkSync(tmp); } catch (e) { /* abaikan */ }
    if (r.code !== 0) return { error: "wg syncconf gagal: " + r.out.trim() };
    // Alamat interface ikut jaringan VPN terbaru (/32: tiap router diberi route sendiri)
    const pre = 32;
    const a = await run("ip", ["-o", "-4", "addr", "show", "dev", WG_IFACE]);
    if (!a.out.includes(`${w.vpsIp}/${pre}`)) {
      await run("ip", ["addr", "flush", "dev", WG_IFACE]);
      await run("ip", ["addr", "add", `${w.vpsIp}/${pre}`, "dev", WG_IFACE]);
    }
  }
  for (const x of d.devices || []) await run("ip", ["route", "replace", `${x.ip}/32`, "dev", WG_IFACE, "src", w.vpsIp]);
  const wgSites = d.sites.filter((x) => isWg(x) && x.wgIp);
  for (const s of wgSites) {
    await run("ip", ["route", "replace", `${s.wgIp}/32`, "dev", WG_IFACE, "src", w.vpsIp]);
    await run("ip", ["route", "replace", s.virtualSubnet, "dev", WG_IFACE, "src", w.vpsIp]);
  }
  // Route lama di wg0 (router yang pindah ke L2TP/ZeroTier, router atau perangkat yang dihapus) dibersihkan,
  // supaya tidak menutupi route ppp/zt untuk alamat yang sama.
  const want = new Set([...(d.devices || []).map((x) => `${x.ip}/32`), ...wgSites.flatMap((s) => [`${s.wgIp}/32`, s.virtualSubnet])]);
  const cur = await run("ip", ["-o", "-4", "route", "show", "dev", WG_IFACE]);
  for (const line of cur.out.split("\n")) {
    const dst = line.trim().split(/\s+/)[0] || "";
    if (!/^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(dst)) continue;
    if (!want.has(dst.includes("/") ? dst : dst + "/32")) await run("ip", ["route", "del", dst, "dev", WG_IFACE]);
  }
  await wgFirewall(w.port);
  return { ok: true };
}
let WG_FW_PORT = 0;
async function wgFirewall(port, remove) {
  const rule = (p) => ["INPUT", "-p", "udp", "--dport", String(p), "-m", "comment", "--comment", "gerbangku wireguard", "-j", "ACCEPT"];
  if (WG_FW_PORT && (remove || WG_FW_PORT !== port)) await ipt(["-D"].concat(rule(WG_FW_PORT)));
  if (remove) { WG_FW_PORT = 0; return; }
  if ((await ipt(["-C"].concat(rule(port)))).code !== 0) await ipt(["-I"].concat(rule(port)));
  WG_FW_PORT = port;
  // UFW aktif: izinkan juga di UFW
  const u = await run("ufw", ["status"]);
  if (u.code === 0 && /Status: active/.test(u.out) && !new RegExp(`^${port}/udp\\s+ALLOW`, "m").test(u.out)) await run("ufw", ["allow", `${port}/udp`]);
}
// Jumlah paket UDP yang sampai ke port WireGuard VPS (penghitung aturan iptables "gerbangku wireguard").
// 0 berarti belum ada paket dari luar sama sekali: biasanya port diblokir firewall provider VPS.
async function wgUdpPackets(port) {
  const r = await run("iptables", ["-w", "-L", "INPUT", "-v", "-x", "-n"]);
  if (r.code !== 0) return null;
  for (const line of r.out.split("\n")) if (line.includes("gerbangku wireguard") && line.includes(`dpt:${port}`)) return parseInt(line.trim().split(/\s+/)[0], 10) || 0;
  return null;
}
// Status peer dari "wg show wg0 dump": handshake, endpoint, data
const WG_PEERS = new Map();
let WG_UP = false;
async function wgPoll() {
  const r = await run("wg", ["show", WG_IFACE, "dump"]);
  WG_UP = r.code === 0;
  const seen = new Set();
  if (WG_UP) {
    const now = Date.now();
    for (const line of r.out.trim().split("\n").slice(1)) {
      const c = line.split("\t");
      if (c.length < 7) continue;
      const hs = parseInt(c[4], 10) * 1000 || 0;
      seen.add(c[0]);
      WG_PEERS.set(c[0], { endpoint: c[2] && c[2] !== "(none)" ? c[2] : "", handshake: hs, rx: parseInt(c[5], 10) || 0, tx: parseInt(c[6], 10) || 0, online: !!hs && now - hs < 180000 });
    }
  }
  for (const k of Array.from(WG_PEERS.keys())) if (!seen.has(k)) WG_PEERS.delete(k);
}
function wgPeerView(s) {
  const p = WG_PEERS.get(s.wgPub) || {};
  return { online: !!p.online, handshake: p.handshake || null, endpoint: p.endpoint || "", rx: p.rx || 0, tx: p.tx || 0 };
}
async function wgStatus(d) {
  await wgPoll();
  const w = d.settings.wg || {};
  const st = settings(d);
  const ver = await run("wg", ["--version"]);
  const sites = d.sites.filter(isWg).map((s) => Object.assign({ id: s.id, name: s.name, wgIp: s.wgIp || "", pub: s.wgPub || "", virtualSubnet: s.virtualSubnet, stale: !!s.wgStale, installed: !!s.installedAt }, wgPeerView(s)));
  return {
    installed: addonInstalled(d, "wireguard"),
    ready: !!wgCfg(d),
    up: WG_UP,
    version: ver.code === 0 ? (ver.out.match(/v[\d.]+/) || [""])[0] : "",
    iface: WG_IFACE,
    pub: w.pub || "",
    port: w.port || 51820,
    udpPackets: await wgUdpPackets(w.port || 51820),
    subnet: tun(d).net,
    vpsIp: tun(d).local,
    endpoint: `${st.publicIp || "IP_PUBLIK_VPS"}:${w.port || 51820}`,
    sites,
  };
}
async function wgSetupCore() {
  const d = loadData();
  const old = d.settings.wg || {};
  const keys = old.priv && old.pub ? { priv: old.priv, pub: old.pub } : wgKeypair();
  d.settings.wg = { port: old.port || 51820, priv: keys.priv, pub: keys.pub };
  const A = (d.settings.addons = d.settings.addons || {});
  A.wireguard = Object.assign({}, A.wireguard || {}, { installed: true, at: (A.wireguard && A.wireguard.at) || new Date().toISOString() });
  saveData(d);
  const r = await wgApply(d);
  if (r.error) return { error: r.error };
  await ensureLoAddr(d);
  return { detail: `${WG_IFACE} ${tun(d).local}/32 · UDP ${d.settings.wg.port}` };
}
// WireGuard bagian inti: dipasang install.sh; kunci dan wg0 disiapkan otomatis saat panel menyala
async function wgEnsureCore() {
  const d = loadData();
  if (addonInstalled(d, "wireguard") && d.settings.wg && d.settings.wg.pub) return;
  if ((await run("wg", ["--version"])).code !== 0) return;
  const r = await wgSetupCore();
  console.log(r.error ? "WireGuard belum siap: " + r.error : "WireGuard siap: " + r.detail);
}
function wgInstallSteps() {
  return [
    {
      label: "Periksa sistem",
      weight: 1,
      run: async (job) => {
        const v = await run("wg", ["--version"]);
        if (v.code === 0) { job.wgHave = true; return { detail: `${v.out.trim().split(" - ")[0]} sudah ada` }; }
        const k = (await run("uname", ["-r"])).out.trim();
        return { detail: `Kernel ${k || "?"}, wireguard-tools akan dipasang` };
      },
    },
    {
      label: "Pasang wireguard-tools",
      weight: 4,
      run: async (job) => {
        if (job.wgHave) return { skip: true, detail: "Sudah terpasang" };
        needrestartGuard();
        const sh = ['echo "@@PROGRESS 20 apt-get update"', "dpkg --configure -a || true", "apt-get -o DPkg::Lock::Timeout=300 update -q", 'echo "@@PROGRESS 60 Memasang wireguard-tools"', "apt-get -o DPkg::Lock::Timeout=300 install -y -q --no-install-recommends wireguard-tools", 'echo "@@PROGRESS 100 $(wg --version)"'].join("\n");
        const r = await runDetached(job, "wireguard", sh, { timeoutMs: 15 * 60 * 1000 });
        if (r.code !== 0) return { error: "Gagal memasang wireguard-tools (lihat log)." };
        return { detail: (await run("wg", ["--version"])).out.trim().split(" - ")[0] || "Terpasang" };
      },
    },
    {
      label: "Siapkan WireGuard di VPS",
      weight: 2,
      run: () => wgSetupCore(),
    },
    {
      label: "Periksa interface",
      weight: 1,
      run: async () => {
        await wgPoll();
        if (!WG_UP) return { error: `Interface ${WG_IFACE} tidak menyala. Cek: journalctl -u wg-quick@${WG_IFACE} -n 30` };
        return { detail: "Menu WireGuard aktif. Buka port UDP di firewall provider VPS bila ada." };
      },
    },
  ];
}
function wgUpgradeSteps() {
  return [
    {
      label: "Perbarui wireguard-tools",
      weight: 4,
      run: async (job) => {
        needrestartGuard();
        const r = await runDetached(job, "wgup", 'echo "@@PROGRESS 30 apt-get update"\napt-get -o DPkg::Lock::Timeout=300 update -q\necho "@@PROGRESS 70 Memasang versi baru"\napt-get -o DPkg::Lock::Timeout=300 install -y -q --only-upgrade wireguard-tools', { timeoutMs: 15 * 60 * 1000 });
        if (r.code !== 0) return { error: "Gagal memperbarui (lihat log)" };
        await checkUpdates().catch(() => {});
        return { detail: (await run("wg", ["--version"])).out.trim().split(" - ")[0] };
      },
    },
  ];
}
function wgRemoveSteps(purge) {
  return [
    {
      label: "Periksa router",
      run: async () => {
        const n = loadData().sites.filter(isWg).length;
        if (n) return { error: `Masih ada ${n} router yang memakai WireGuard. Pindahkan ke jalur lain atau hapus dulu.` };
        return {};
      },
    },
    {
      label: "Matikan interface",
      run: async () => {
        await run("systemctl", ["disable", "--now", `wg-quick@${WG_IFACE}`], 30000);
        const d = loadData();
        await wgFirewall((d.settings.wg || {}).port || 51820, true);
        return { detail: `${WG_IFACE} dimatikan, port UDP ditutup` };
      },
    },
    {
      label: purge ? "Hapus WireGuard dari VPS" : "Biarkan paket di VPS",
      run: async (job) => {
        if (!purge) return { detail: "wireguard-tools dan kunci VPS tetap disimpan (bisa dipasang lagi dengan kunci yang sama)" };
        try { fs.unlinkSync(WG_CONF); } catch (e) { /* abaikan */ }
        const d = loadData();
        delete d.settings.wg;
        saveData(d);
        const r = await runDetached(job, "wgpurge", "apt-get -o DPkg::Lock::Timeout=300 purge -y -q wireguard-tools || true", { timeoutMs: 10 * 60 * 1000 });
        return { detail: r.code === 0 ? "wireguard-tools, konfigurasi, dan kunci VPS dihapus" : "Konfigurasi dihapus; paket gagal dihapus (lihat log)" };
      },
    },
    {
      label: "Nonaktifkan di panel",
      run: async () => {
        const d = loadData();
        const A = (d.settings.addons = d.settings.addons || {});
        A.wireguard = Object.assign({}, A.wireguard || {}, { installed: false, removedAt: new Date().toISOString() });
        saveData(d);
        await ensureLoAddr(d);
        return { detail: "Menu WireGuard disembunyikan" };
      },
    },
  ];
}
// Pemilihan langkah aplikasi sistem
function sysSteps(id, action, purge) {
  if (id === "wireguard") return action === "remove" ? wgRemoveSteps(purge) : action === "update" ? wgUpgradeSteps() : wgInstallSteps();
  return action === "remove" ? ztRemoveSteps(purge) : action === "update" ? ztUpgradeSteps() : ztInstallSteps();
}
// Status online router ZeroTier (ping), diperbarui oleh pemantau
const ZT_ONLINE = new Map();
async function ztPingAll(d) {
  const list = d.sites.filter((s) => isZt(s) && s.ztIp);
  await Promise.all(
    list.map(async (s) => {
      const r = await run("ping", ["-c", "1", "-W", "2", s.ztIp]);
      let ok = r.code === 0;
      if (!ok) ok = (await run("ping", ["-c", "1", "-W", "2", s.ztIp])).code === 0; // coba sekali lagi
      ZT_ONLINE.set(s.id, ok);
    }),
  );
  for (const id of Array.from(ZT_ONLINE.keys())) if (!list.some((s) => s.id === id)) ZT_ONLINE.delete(id);
}
// Peta router -> nama interface jika tersambung ("" jika putus)
async function siteLinks(d, peers) {
  return linksSync(d, peers || (await onlinePeers()));
}
function linksSync(d, peers) {
  const z = ztCfg(d);
  const m = {};
  for (const s of d.sites) m[s.id] = isZt(s) ? (ZT_ONLINE.get(s.id) ? (z && z.iface) || "zt" : "") : isWg(s) ? ((WG_PEERS.get(s.wgPub) || {}).online ? WG_IFACE : "") : peers[s.tunnelIp] || "";
  return m;
}
// URL ACS sama untuk semua router: IP .1 jaringan VPN dipasang juga di loopback
let LO_ADDR = "";
async function ensureLoAddr(d) {
  const want = ztCfg(d) || wgCfg(d) ? tun(d).local : "";
  if (LO_ADDR && LO_ADDR !== want) await run("ip", ["addr", "del", `${LO_ADDR}/32`, "dev", "lo"]);
  if (want) await run("ip", ["addr", "replace", `${want}/32`, "dev", "lo"]);
  LO_ADDR = want;
}

// =====================================================================
//  Utilitas umum: berkas JSON, waktu, HTTP keluar
// =====================================================================
function readJson(file, def) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (e) {
    return def;
  }
}
function writeJson(file, obj) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = file + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(obj), { mode: 0o600 });
  fs.renameSync(tmp, file);
}
function tzName(d) {
  const t = d && d.settings && d.settings.timezone;
  return TIMEZONES[t] ? t : "Asia/Makassar";
}
const BULAN = ["Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"];
function localDate(t, tz) {
  return new Date(t + TIMEZONES[tz].off * 3600 * 1000);
}
function pad2(n) {
  return String(n).padStart(2, "0");
}
function fmtClock(t, tz, withDate) {
  const x = localDate(t, tz);
  const jam = `${pad2(x.getUTCHours())}.${pad2(x.getUTCMinutes())}`;
  return withDate ? `${x.getUTCDate()} ${BULAN[x.getUTCMonth()]} ${jam}` : jam;
}
function fmtDur(ms) {
  const mins = Math.round(ms / 60000);
  if (mins < 1) return "kurang dari 1 menit";
  const d = Math.floor(mins / 1440);
  const h = Math.floor((mins % 1440) / 60);
  const m = mins % 60;
  const parts = [];
  if (d) parts.push(d + " hari");
  if (h) parts.push(h + " jam");
  if (m && !d) parts.push(m + " menit");
  return parts.slice(0, 2).join(" ");
}
function escHtml(s) {
  return String(s == null ? "" : s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
}
function clampInt(v, min, max, def) {
  const n = parseInt(v, 10);
  if (isNaN(n)) return def;
  return Math.min(max, Math.max(min, n));
}
// Permintaan HTTP(S) keluar; selalu resolve, tidak pernah throw
function httpJson(method, urlStr, body, headers, timeoutMs) {
  return new Promise((resolve) => {
    let u;
    try {
      u = new URL(urlStr);
    } catch (e) {
      return resolve({ status: 0, error: "URL tidak valid" });
    }
    const mod = u.protocol === "http:" ? http : https;
    const raw = typeof body === "string";
    const data = body == null ? null : Buffer.from(raw ? body : JSON.stringify(body));
    const h = Object.assign({ Accept: "application/json", "User-Agent": "gerbangku-panel" }, headers || {});
    if (data) {
      h["Content-Type"] = raw ? "text/plain" : "application/json";
      h["Content-Length"] = data.length;
    }
    const req = mod.request(u, { method, family: 4, headers: h, timeout: timeoutMs || 15000 }, (res) => {
      const ch = [];
      res.on("data", (c) => ch.push(c));
      res.on("end", () => {
        const text = Buffer.concat(ch).toString("utf8");
        let json = null;
        try {
          json = JSON.parse(text);
        } catch (e) {
          json = null;
        }
        resolve({ status: res.statusCode, json, text });
      });
    });
    req.on("timeout", () => req.destroy(new Error("waktu habis")));
    req.on("error", (e) => resolve({ status: 0, error: e.message }));
    if (data) req.write(data);
    req.end();
  });
}

// =====================================================================
//  Log aktivitas
// =====================================================================
function logActivity(req, action, detail) {
  try {
    let a = readJson(ACTIVITY_FILE, []);
    if (!Array.isArray(a)) a = [];
    const now = Date.now();
    a.push({ t: now, ip: req ? clientIp(req) : "sistem", a: action, d: String(detail || "").slice(0, 300) });
    a = a.filter((x) => x.t >= now - RETENTION_MS);
    if (a.length > 5000) a = a.slice(-5000);
    writeJson(ACTIVITY_FILE, a);
  } catch (e) {
    console.error("Gagal menulis log aktivitas:", e.message);
  }
}

// =====================================================================
//  Riwayat koneksi & uptime
// =====================================================================
function loadHistory() {
  const h = readJson(HISTORY_FILE, null) || {};
  h.sites = h.sites || {};
  return h;
}
function siteState(s, online) {
  if (!s.installedAt) return "pending";
  return online ? "up" : "down";
}
function makeDownIn(events, now) {
  return (from, to) =>
    events.reduce((a, e) => {
      const s0 = Math.max(e.s, from);
      const e0 = Math.min(e.e == null ? now : e.e, to);
      return a + Math.max(0, e0 - s0);
    }, 0);
}
function siteUptime(s, h, now) {
  const start = s.installedAt ? Date.parse(s.installedAt) : null;
  if (!start) return null;
  const r = h.sites[s.id];
  const events = (r && r.events) || [];
  const downIn = makeDownIn(events, now);
  const win = (ms) => {
    const from = Math.max(now - ms, start);
    const tot = now - from;
    if (tot < 60000) return null;
    return Math.max(0, Math.min(100, 100 * (1 - downIn(from, now) / tot)));
  };
  return { d1: win(DAY_MS), d7: win(7 * DAY_MS), d30: win(30 * DAY_MS), start, events, downIn };
}
function siteHistory(s, h, now, tz) {
  const u = siteUptime(s, h, now);
  if (!u) return { pending: true, tz: TIMEZONES[tz].label };
  const off = TIMEZONES[tz].off * 3600 * 1000;
  const todayStart = Math.floor((now + off) / DAY_MS) * DAY_MS - off;
  const days = [];
  for (let i = 29; i >= 0; i--) {
    const ds = todayStart - i * DAY_MS;
    const de = Math.min(ds + DAY_MS, now);
    const x = localDate(ds, tz);
    const label = `${x.getUTCDate()} ${BULAN[x.getUTCMonth()]}`;
    if (de <= u.start) {
      days.push({ label, status: "nodata" });
      continue;
    }
    const from = Math.max(ds, u.start);
    const down = u.downIn(from, de);
    const count = u.events.filter((e) => e.s < de && (e.e == null ? now : e.e) > from).length;
    const pct = 100 * (1 - down / Math.max(1, de - from));
    days.push({ label, down, count, pct, status: down === 0 ? "ok" : down < 30 * 60000 ? "minor" : "major" });
  }
  const events = u.events
    .slice(-100)
    .reverse()
    .map((e) => ({ s: e.s, e: e.e, dur: (e.e == null ? now : e.e) - e.s, open: e.e == null }));
  const r = h.sites[s.id];
  return {
    pending: false,
    tz: TIMEZONES[tz].label,
    installedAt: s.installedAt,
    uptime: { d1: u.d1, d7: u.d7, d30: u.d30 },
    days,
    events,
    state: r ? r.state : null,
    since: r ? r.since : null,
  };
}

// =====================================================================
//  Notifikasi Telegram
// =====================================================================
function tgConfig(d) {
  const t = (d.settings && d.settings.telegram) || {};
  const c = {
    enabled: t.enabled !== false,
    token: t.token || "",
    botName: t.botName || "",
    chatId: t.chatId || "",
    chatTitle: t.chatTitle || "",
    threadId: parseInt(t.threadId, 10) || 0,
    threadName: t.threadName || "",
    delayMin: clampInt(t.delayMin, 1, 1440, 3),
    notifyRecovery: t.notifyRecovery !== false,
    remindMin: t.remindMin == null ? 60 : clampInt(t.remindMin, 0, 1440, 60),
    quietStart: t.quietStart || "",
    quietEnd: t.quietEnd || "",
    events: Object.assign({}, TG_EVENT_DEF, t.events || {}),
  };
  c.active = c.enabled && !!c.token && !!c.chatId;
  return c;
}
// Notifikasi tambahan selain VPN putus/tersambung (bisa dipilih di Pengaturan → Notifikasi Telegram)
const TG_EVENTS = [
  ["routerAdd", "Router ditambah atau dihapus"],
  ["routerFirst", "Router tersambung pertama kali"],
  ["login", "Login ke panel berhasil"],
  ["password", "Password admin diganti"],
  ["update", "Pembaruan panel atau aplikasi tersedia"],
  ["job", "Aplikasi dipasang, diperbarui, atau gagal"],
];
const TG_EVENT_DEF = { routerAdd: true, routerFirst: true, login: false, password: true, update: true, job: true };
function tgEvent(d, key, text) {
  try {
    const c = tgConfig(d);
    if (!c.active || !c.events[key]) return;
    tgEnqueue(`${text}\n${escHtml(brandOf(d))} · ${fmtClock(Date.now(), tzName(d), true)}`);
    tgFlush();
  } catch (e) {
    // abaikan
  }
}
function isQuiet(c, tz, now) {
  if (!c.quietStart || !c.quietEnd || c.quietStart === c.quietEnd) return false;
  const toMin = (v) => {
    const [h, m] = v.split(":").map((x) => parseInt(x, 10));
    return h * 60 + m;
  };
  const x = localDate(now || Date.now(), tz);
  const cur = x.getUTCHours() * 60 + x.getUTCMinutes();
  const s = toMin(c.quietStart);
  const e = toMin(c.quietEnd);
  return s < e ? cur >= s && cur < e : cur >= s || cur < e;
}
function tgErr(r) {
  if (r.status === 0) return `VPS tidak bisa menghubungi Telegram (${r.error}).`;
  const desc = (r.json && r.json.description) || `HTTP ${r.status}`;
  const map = [
    [/chat not found/i, "Grup tidak ditemukan. Pastikan bot sudah dimasukkan ke grup."],
    [/thread not found|topic/i, "Topik tidak ditemukan. Klik Deteksi lalu pilih ulang topik."],
    [/kicked|not a member/i, "Bot sudah dikeluarkan dari grup."],
    [/not enough rights|have no rights|need administrator/i, "Bot tidak punya izin mengirim pesan di grup/topik ini. Jadikan bot admin."],
    [/upgraded to a supergroup/i, "Grup berubah menjadi supergroup. Klik Deteksi lalu pilih grupnya lagi."],
    [/webhook/i, "Bot ini masih memakai webhook (terhubung ke aplikasi lain). Hapus webhook dulu lewat tombol Hapus webhook, atau pakai bot khusus untuk panel."],
    [/terminated by other getUpdates/i, "Bot ini sedang dibaca aplikasi lain. Hentikan aplikasi itu atau pakai bot khusus untuk panel."],
  ];
  for (const [re, msg] of map) if (re.test(desc)) return msg;
  if (r.status === 401 || r.status === 404 || /^(unauthorized|not found)$/i.test(desc)) return "Token bot salah atau bot sudah dihapus.";
  return "Telegram menolak: " + desc;
}
async function tgCall(token, method, params) {
  return httpJson("POST", `${TG_API}/bot${token}/${method}`, params || {}, null, 20000);
}
async function tgSend(c, text, silent) {
  const params = { chat_id: c.chatId, text, parse_mode: "HTML", disable_web_page_preview: true, disable_notification: !!silent };
  if (c.threadId) params.message_thread_id = c.threadId;
  const r = await tgCall(c.token, "sendMessage", params);
  if (r.json && r.json.ok) return { ok: true };
  return { ok: false, error: tgErr(r), fatal: r.status >= 400 && r.status < 500 && r.status !== 429 };
}
const TG_STATUS = { lastOk: 0, lastError: "", lastErrorAt: 0 };
const tgQueue = [];
let tgBusy = false;
function tgEnqueue(text) {
  tgQueue.push({ text, created: Date.now() });
  while (tgQueue.length > 50) tgQueue.shift();
}
async function tgFlush() {
  if (tgBusy) return;
  tgBusy = true;
  try {
    while (tgQueue.length) {
      const d = loadData();
      const c = tgConfig(d);
      if (!c.active) {
        tgQueue.length = 0;
        break;
      }
      const it = tgQueue[0];
      const r = await tgSend(c, it.text, isQuiet(c, tzName(d)));
      if (r.ok) {
        tgQueue.shift();
        TG_STATUS.lastOk = Date.now();
        TG_STATUS.lastError = "";
        continue;
      }
      if (TG_STATUS.lastError !== r.error) logActivity(null, "Notifikasi Telegram gagal", r.error);
      TG_STATUS.lastError = r.error;
      TG_STATUS.lastErrorAt = Date.now();
      console.error("Telegram gagal:", r.error);
      // Pesan yang ditolak permanen atau sudah lebih dari 1 jam dibuang; lainnya dicoba lagi nanti
      if (r.fatal || Date.now() - it.created > 3600 * 1000) {
        tgQueue.shift();
        continue;
      }
      break;
    }
  } finally {
    tgBusy = false;
  }
}
function siteLabel(s) {
  return `<b>${escHtml(s.name)}</b>${s.note ? ` <i>(${escHtml(s.note)})</i>` : ""}`;
}
function listLines(items, fn) {
  const max = 30;
  const lines = items.slice(0, max).map(fn);
  if (items.length > max) lines.push(`… dan ${items.length - max} router lainnya`);
  return lines.join("\n");
}
function msgDown(list, now, tz) {
  if (list.length === 1) {
    const x = list[0];
    return `🔴 <b>VPN TERPUTUS</b>\n${siteLabel(x.s)}\nPutus sejak ${fmtClock(x.since, tz, true)} (${fmtDur(now - x.since)})`;
  }
  return `🔴 <b>${list.length} VPN TERPUTUS</b>\n` + listLines(list, (x) => `• ${siteLabel(x.s)} — sejak ${fmtClock(x.since, tz)}`);
}
function msgUp(list) {
  if (list.length === 1) {
    const x = list[0];
    return `✅ <b>VPN TERSAMBUNG LAGI</b>\n${siteLabel(x.s)}\nSempat putus ${fmtDur(x.dur)}`;
  }
  return `✅ <b>${list.length} VPN TERSAMBUNG LAGI</b>\n` + listLines(list, (x) => `• ${siteLabel(x.s)} — putus ${fmtDur(x.dur)}`);
}
function msgRemind(list, now) {
  return `⏰ <b>MASIH TERPUTUS</b>\n` + listLines(list, (x) => `• ${siteLabel(x.s)} — sudah ${fmtDur(now - x.since)}`);
}

// =====================================================================
//  Pemantau: cek status VPN berkala -> riwayat + notifikasi
// =====================================================================
let monitorBusy = false;
let ztRefreshAt = 0;
let SITES_SIG = null;
async function monitorTick() {
  if (monitorBusy) return;
  monitorBusy = true;
  try {
    if (Date.now() - ztRefreshAt >= 5 * 60 * 1000) {
      ztRefreshAt = Date.now();
      if (ztCfg(loadData())) await ztRefresh(null).catch((e) => console.error("Pemeriksaan ZeroTier gagal:", e.message));
      await genieSync(loadData()).catch((e) => console.error("Sinkron rentang GenieACS gagal:", e.message));
    }
    await ztPingAll(loadData());
    if (wgCfg(loadData())) await wgPoll();
    await refreshPublicIps(loadData()).catch(() => {});
    const peers = await onlinePeers();
    // Mulai di sini semua sinkron (tidak ada await) supaya tidak menimpa perubahan dari panel
    const now = Date.now();
    const d = loadData();
    const h = loadHistory();
    const tz = tzName(d);
    const c = tgConfig(d);
    const delay = c.delayMin * MIN_MS;
    const remind = c.remindMin * MIN_MS;
    let dataChanged = false;
    const downList = [];
    const upList = [];
    const remindList = [];
    const ids = new Set();
    const links = linksSync(d, peers);
    const sig = d.sites.map((s) => s.id + (links[s.id] ? "1" : "0")).join(",");
    if (sig !== SITES_SIG) {
      if (SITES_SIG !== null) sseSend("sites");
      SITES_SIG = sig;
    }
    for (const s of d.sites) {
      ids.add(s.id);
      const online = !!links[s.id];
      if (!s.installedAt) {
        // Belum pernah tersambung = menunggu pemasangan: tidak dicatat, tidak dikirim notifikasi
        if (!online) continue;
        s.installedAt = new Date(now).toISOString();
        dataChanged = true;
        logActivity(null, "Router tersambung pertama kali", s.name);
        tgEvent(d, "routerFirst", `🟢 <b>ROUTER TERPASANG</b>\n${escHtml(s.name)} tersambung ke VPS untuk pertama kali (${TR_LABEL[trOf(s)]}).`);
      }
      let r = h.sites[s.id];
      if (!r) {
        r = h.sites[s.id] = { state: online ? "up" : "down", since: now, events: [], alerted: false, lastRemind: 0 };
        if (!online) r.events.push({ s: now, e: null });
      } else if (online && r.state === "down") {
        const ev = r.events[r.events.length - 1];
        if (ev && ev.e == null) ev.e = now;
        if (r.alerted) upList.push({ s, dur: now - r.since });
        r.state = "up";
        r.since = now;
        r.alerted = false;
        r.lastRemind = 0;
      } else if (!online && r.state === "up") {
        r.state = "down";
        r.since = now;
        r.alerted = false;
        r.events.push({ s: now, e: null });
      }
      if (r.state === "down" && c.active) {
        if (!r.alerted && now - r.since >= delay) {
          downList.push({ s, since: r.since });
          r.alerted = true;
          r.lastRemind = now;
        } else if (r.alerted && remind > 0 && now - (r.lastRemind || r.since) >= remind) {
          remindList.push({ s, since: r.since });
          r.lastRemind = now;
        }
      }
    }
    for (const id of Object.keys(h.sites)) if (!ids.has(id)) delete h.sites[id];
    const cutoff = now - RETENTION_MS;
    for (const r of Object.values(h.sites)) r.events = (r.events || []).filter((e) => e.e == null || e.e >= cutoff);
    h.lastTick = now;
    writeJson(HISTORY_FILE, h);
    if (dataChanged) saveData(d);
    if (c.active) {
      if (downList.length) tgEnqueue(msgDown(downList, now, tz));
      if (upList.length && c.notifyRecovery) tgEnqueue(msgUp(upList));
      if (remindList.length) tgEnqueue(msgRemind(remindList, now));
    }
  } catch (e) {
    console.error("Pemantau gagal:", e.message);
  } finally {
    monitorBusy = false;
  }
  tgFlush();
}

// Baca grup & topik yang pernah dilihat bot (dari getUpdates)
async function tgDetect(token) {
  const me = await tgCall(token, "getMe", {});
  if (!(me.json && me.json.ok)) return { error: tgErr(me) };
  const up = await tgCall(token, "getUpdates", { limit: 100, timeout: 0 });
  if (!(up.json && up.json.ok)) return { error: tgErr(up), webhook: up.status === 409 && /webhook/i.test((up.json && up.json.description) || "") };
  const chats = new Map();
  const gone = new Set();
  for (const u of up.json.result || []) {
    const m = u.message || u.edited_message;
    const cm = u.my_chat_member;
    const chat = (m && m.chat) || (cm && cm.chat);
    if (!chat || !["group", "supergroup"].includes(chat.type)) continue;
    const id = String(chat.id);
    if (m && m.migrate_to_chat_id) gone.add(id);
    let c = chats.get(id);
    if (!c) {
      c = { id, title: chat.title || id, isForum: !!chat.is_forum, topics: new Map(), removed: false };
      chats.set(id, c);
    }
    c.title = chat.title || c.title;
    if (chat.is_forum) c.isForum = true;
    if (cm) c.removed = ["left", "kicked"].includes(cm.new_chat_member && cm.new_chat_member.status);
    else if (m) c.removed = false;
    if (m && m.is_topic_message && m.message_thread_id) {
      const tid = m.message_thread_id;
      const nm =
        (m.forum_topic_created && m.forum_topic_created.name) ||
        (m.forum_topic_edited && m.forum_topic_edited.name) ||
        (m.reply_to_message && m.reply_to_message.forum_topic_created && m.reply_to_message.forum_topic_created.name) ||
        "";
      if (nm || !c.topics.has(tid)) c.topics.set(tid, nm || c.topics.get(tid) || `Topik #${tid}`);
    }
  }
  const list = [];
  for (const c of chats.values()) {
    if (gone.has(c.id) || c.removed) continue;
    list.push({ id: c.id, title: c.title, isForum: c.isForum, topics: Array.from(c.topics, ([id, name]) => ({ id, name })) });
  }
  return { bot: { username: me.json.result.username, name: me.json.result.first_name }, chats: list };
}

// =====================================================================
//  Cloudflare DNS + HTTPS (bertahap, gagal = dibatalkan)
// =====================================================================
function isHostname(v) {
  return /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(v);
}
function certPaths(domain) {
  const base = `${LE_LIVE}/${domain}`;
  return { cert: `${base}/fullchain.pem`, key: `${base}/privkey.pem` };
}
function certExpiry(domain) {
  try {
    const x = new crypto.X509Certificate(fs.readFileSync(certPaths(domain).cert));
    return Date.parse(x.validTo);
  } catch (e) {
    return null;
  }
}
let CF_JOB = null;
function cfSteps(withHttps) {
  const s = [
    { key: "token", label: "Cek token", desc: "Token Cloudflare valid dan aktif" },
    { key: "zone", label: "Cek domain", desc: "Domain terdaftar dan aktif di akun Cloudflare" },
    { key: "perm", label: "Cek izin DNS", desc: "Token boleh membaca DNS domain ini" },
    { key: "ip", label: "IP publik VPS", desc: "Mendeteksi IP publik VPS ini" },
    { key: "dns", label: "Record DNS", desc: "Membuat / memperbarui record A (DNS only, awan abu-abu)" },
    { key: "resolve", label: "Cek ulang domain", desc: "Domain sudah mengarah ke IP VPS" },
  ];
  if (withHttps) s.push({ key: "cert", label: "Sertifikat HTTPS", desc: "Menerbitkan sertifikat Let's Encrypt (bisa 1–2 menit)" });
  s.push({ key: "apply", label: "Terapkan", desc: withHttps ? "Alamat VPS diganti ke domain dan panel pindah ke HTTPS" : "Alamat VPS diganti ke domain" });
  return s;
}
async function cfApi(job, method, p, body) {
  const r = await httpJson(method, CF_API + p, body, { Authorization: "Bearer " + job.token }, 20000);
  const j = r.json || {};
  return { ok: !!j.success, result: j.result, errors: j.errors || [], status: r.status, error: r.error };
}
function cfErr(r) {
  if (r.status === 0) return `VPS tidak bisa menghubungi Cloudflare (${r.error}).`;
  const e = (r.errors || []).map((x) => (x.code ? `${x.message} [${x.code}]` : x.message)).join("; ");
  return e || `HTTP ${r.status}`;
}
function cfPermErr(r) {
  return r.status === 403 || (r.errors || []).some((x) => [10000, 9109, 1000].includes(x.code));
}
// IP publik asli VPS (dari luar), disimpan sementara 10 menit
let REAL_IP = { ip: "", at: 0 };
async function realPublicIp(force) {
  if (!force && REAL_IP.ip && Date.now() - REAL_IP.at < 10 * 60e3) return REAL_IP.ip;
  const r = await httpJson("GET", IP_TRACE, null, { Accept: "text/plain" }, 10000);
  const m = (r.text || "").match(/^ip=(\d+\.\d+\.\d+\.\d+)$/m);
  const ip = m ? m[1] : detectPublicIp();
  if (ip) REAL_IP = { ip, at: Date.now() };
  return ip || "";
}
// Domain alamat VPS (custom atau Cloudflare) harus mengarah ke IP VPS ini
let VPS_DOM = null; // { domain, ok, ips, ip, at, error }
async function vpsDomainCheck(domain) {
  const ip = await realPublicIp();
  const r = await dohLookup(domain);
  const out = { domain, ip, ips: r.ips || [], at: Date.now(), ok: false, error: "" };
  if (!r.ok) out.error = "DNS domain tidak bisa dibaca" + (r.error ? ` (${r.error})` : "");
  else if (!out.ips.length) out.error = `${domain} belum punya record A`;
  else if (!ip) out.error = "IP publik VPS tidak terdeteksi";
  else if (!out.ips.includes(ip)) out.error = `${domain} mengarah ke ${out.ips.join(", ")}, bukan ke IP VPS ini (${ip})`;
  else out.ok = true;
  return out;
}
async function vpsDomainTick() {
  try {
    const d = loadData();
    const v = String((d.settings && d.settings.publicIp) || "");
    if (!v || ipToInt(v) !== null) { VPS_DOM = null; return; }
    const prev = VPS_DOM;
    VPS_DOM = await vpsDomainCheck(v);
    if (prev && prev.ok && !VPS_DOM.ok) logActivity(null, "Domain VPS tidak mengarah ke VPS", VPS_DOM.error);
    if (!prev || prev.ok !== VPS_DOM.ok) sseSend("data");
  } catch (e) {
    // abaikan
  }
}
async function dohLookup(domain) {
  const r = await httpJson("GET", `${DOH_URL}?name=${encodeURIComponent(domain)}&type=A`, null, { Accept: "application/dns-json" }, 10000);
  const ans = ((r.json && r.json.Answer) || []).filter((a) => a.type === 1).map((a) => a.data);
  return { ok: r.status === 200, ips: ans, error: r.error };
}
async function cfRunStep(job, key) {
  const c = job.ctx;
  if (key === "token") {
    const r = await cfApi(job, "GET", "/user/tokens/verify");
    if (r.ok) {
      if (r.result && r.result.status !== "active") return { ok: false, detail: `Token tidak aktif (status: ${r.result.status})`, hint: "Aktifkan token di Cloudflare → My Profile → API Tokens, atau buat token baru." };
      return { ok: true, detail: "Token aktif" };
    }
    // Token milik akun (bukan profil) tidak bisa dicek di /user; coba langsung baca zona
    const z = await cfApi(job, "GET", "/zones?per_page=1");
    if (z.ok) return { ok: true, detail: "Token valid" };
    return {
      ok: false,
      detail: "Token ditolak Cloudflare: " + cfErr(r),
      hint: 'Buat token di Cloudflare → My Profile → API Tokens → Create Token → template "Edit zone DNS" → tambahkan izin Zone → Zone → Read → Zone Resources: pilih domain Anda. Salin token-nya (bukan Global API Key).',
    };
  }
  if (key === "zone") {
    const labels = job.domain.split(".");
    let zone = null;
    let lastErr = null;
    for (let i = 0; i <= labels.length - 2 && !zone; i++) {
      const name = labels.slice(i).join(".");
      const r = await cfApi(job, "GET", `/zones?name=${encodeURIComponent(name)}`);
      if (r.ok && Array.isArray(r.result) && r.result.length) zone = r.result[0];
      else if (!r.ok) lastErr = r;
    }
    if (!zone)
      return {
        ok: false,
        detail: lastErr && cfPermErr(lastErr) ? `Token tidak boleh membaca domain ini (${cfErr(lastErr)})` : "Domain tidak ditemukan di akun Cloudflare ini",
        hint: "Edit token di Cloudflare: Permissions harus berisi Zone → Zone → Read dan Zone → DNS → Edit, dan Zone Resources → Include → Specific zone → domain Anda. Klik Update token, tunggu 1 menit, lalu coba lagi.",
      };
    if (zone.status !== "active")
      return { ok: false, detail: `Domain belum aktif di Cloudflare (status: ${zone.status})`, hint: "Ganti nameserver domain (di tempat Anda membeli domain) ke nameserver Cloudflare, lalu tunggu sampai statusnya Active." };
    c.zone = { id: zone.id, name: zone.name };
    return { ok: true, detail: `Zona ${zone.name} aktif` };
  }
  if (key === "perm") {
    const r = await cfApi(job, "GET", `/zones/${c.zone.id}/dns_records?name=${encodeURIComponent(job.domain)}&per_page=100`);
    if (!r.ok)
      return {
        ok: false,
        detail: cfPermErr(r) ? "Token tidak punya izin DNS untuk domain ini" : "Gagal membaca DNS: " + cfErr(r),
        hint: "Edit token di Cloudflare: Permissions → Zone → DNS → Edit, untuk domain ini.",
      };
    c.records = r.result || [];
    return { ok: true, detail: c.records.length ? `Bisa membaca DNS · ${c.records.length} record untuk ${job.domain}` : `Bisa membaca DNS · ${job.domain} belum punya record` };
  }
  if (key === "ip") {
    const r = await httpJson("GET", IP_TRACE, null, { Accept: "text/plain" }, 10000);
    const m = (r.text || "").match(/^ip=(\d+\.\d+\.\d+\.\d+)$/m);
    let ip = m ? m[1] : "";
    if (!ip) ip = detectPublicIp();
    if (!ip) return { ok: false, detail: "IP publik VPS tidak terdeteksi", hint: "Pastikan VPS terhubung ke internet." };
    c.ip = ip;
    return { ok: true, detail: `IP VPS: ${ip}` };
  }
  if (key === "dns") {
    const recs = c.records || [];
    const cname = recs.find((x) => x.type === "CNAME");
    if (cname) return { ok: false, detail: `Sudah ada record CNAME untuk ${job.domain}`, hint: "Hapus record CNAME itu di dashboard Cloudflare, atau pakai subdomain lain." };
    const as = recs.filter((x) => x.type === "A");
    if (as.length > 1) return { ok: false, detail: `Ada ${as.length} record A untuk ${job.domain}`, hint: "Sisakan satu record A saja di dashboard Cloudflare, atau pakai subdomain lain." };
    const warn = recs.some((x) => x.type === "AAAA") ? " · Perhatian: ada record AAAA, pastikan juga mengarah ke VPS ini" : "";
    const permHint = "Edit token di Cloudflare: Permissions → Zone → DNS → Edit.";
    if (as.length === 1) {
      const a = as[0];
      c.recordId = a.id;
      if (a.content === c.ip && !a.proxied) return { ok: true, detail: `Record A sudah benar (${job.domain} → ${c.ip}), tidak diubah` + warn };
      const r = await cfApi(job, "PATCH", `/zones/${c.zone.id}/dns_records/${a.id}`, { content: c.ip, proxied: false });
      if (!r.ok) return { ok: false, detail: (cfPermErr(r) ? "Token tidak punya izin mengubah DNS" : "Gagal memperbarui record: ") + (cfPermErr(r) ? "" : cfErr(r)), hint: permHint };
      c.prev = { id: a.id, content: a.content, proxied: !!a.proxied };
      return { ok: true, detail: `Record A diperbarui: ${a.content}${a.proxied ? " (proxied)" : ""} → ${c.ip} (DNS only)` + warn };
    }
    const r = await cfApi(job, "POST", `/zones/${c.zone.id}/dns_records`, { type: "A", name: job.domain, content: c.ip, ttl: 1, proxied: false });
    if (!r.ok) return { ok: false, detail: (cfPermErr(r) ? "Token tidak punya izin mengubah DNS" : "Gagal membuat record: ") + (cfPermErr(r) ? "" : cfErr(r)), hint: permHint };
    c.created = r.result.id;
    c.recordId = r.result.id;
    return { ok: true, detail: `Record A dibuat: ${job.domain} → ${c.ip} (DNS only)` + warn };
  }
  if (key === "resolve") {
    const until = Date.now() + 30000;
    let last = null;
    while (Date.now() < until) {
      last = await dohLookup(job.domain);
      if (last.ips.includes(c.ip)) return { ok: true, detail: `${job.domain} → ${c.ip}` };
      await new Promise((z) => setTimeout(z, 3000));
    }
    return {
      ok: false,
      detail: last && last.ips.length ? `${job.domain} masih mengarah ke ${last.ips.join(", ")}` : `${job.domain} belum bisa ditemukan di DNS`,
      hint: "DNS belum menyebar. Tunggu beberapa menit lalu coba lagi.",
    };
  }
  if (key === "cert") {
    const v = await run("certbot", ["--version"]);
    if (v.code === -2) return { ok: false, detail: "certbot belum terpasang di VPS", hint: "Jalankan ulang: cd /root/gerbangku && git pull && bash install-panel.sh" };
    try {
      c.prevIni = fs.existsSync(CF_INI) ? fs.readFileSync(CF_INI, "utf8") : null;
      fs.mkdirSync(path.dirname(CF_INI), { recursive: true });
      fs.writeFileSync(CF_INI, `dns_cloudflare_api_token = ${job.token}\n`, { mode: 0o600 });
      fs.chmodSync(CF_INI, 0o600);
      c.iniWritten = true;
    } catch (e) {
      return { ok: false, detail: "Gagal menulis berkas token: " + e.message };
    }
    const r = await run(
      "certbot",
      ["certonly", "--non-interactive", "--agree-tos", "--register-unsafely-without-email", "--keep-until-expiring", "--dns-cloudflare", "--dns-cloudflare-credentials", CF_INI, "--dns-cloudflare-propagation-seconds", "30", "--cert-name", job.domain, "-d", job.domain],
      300000,
    );
    if (r.code !== 0) {
      const tail = r.out.trim().split("\n").filter(Boolean).slice(-3).join(" ").slice(0, 300);
      return { ok: false, detail: "Sertifikat gagal terbit" + (tail ? `: ${tail}` : ""), hint: "Pastikan token punya izin DNS Edit. Let's Encrypt membatasi 5 kali gagal per jam, jadi tunggu sebentar sebelum mencoba lagi." };
    }
    try {
      const p = certPaths(job.domain);
      tls.createSecureContext({ cert: fs.readFileSync(p.cert), key: fs.readFileSync(p.key) });
    } catch (e) {
      return { ok: false, detail: "Berkas sertifikat tidak bisa dibaca: " + e.message };
    }
    const exp = certExpiry(job.domain);
    return { ok: true, detail: exp ? `Sertifikat berlaku sampai ${fmtClock(exp, job.tz, true)}, diperpanjang otomatis` : "Sertifikat terbit" };
  }
  if (key === "apply") {
    const d = loadData();
    d.settings = d.settings || {};
    const s = d.settings;
    const before = s.publicIp || "";
    if (!s.cloudflare) s.publicIpBeforeCf = before;
    const hadHttps = !!(s.cloudflare && s.cloudflare.https);
    s.publicIp = job.domain;
    s.cloudflare = { domain: job.domain, zoneId: c.zone.id, zoneName: c.zone.name, recordId: c.recordId, ip: c.ip, https: job.https, token: job.token, appliedAt: new Date().toISOString() };
    if (job.https) {
      try {
        await httpsEnable(job.domain);
      } catch (e) {
        return { ok: false, detail: "Panel gagal memakai sertifikat: " + e.message };
      }
    } else if (hadHttps) httpsDisable();
    saveData(d);
    return {
      ok: true,
      detail: `Alamat VPS sekarang ${job.domain}` + (job.https ? ` · Panel: https://${job.domain}:${PORT}` : ""),
      url: job.https ? `https://${job.domain}:${PORT}/` : null,
    };
  }
  return { ok: null, detail: "Langkah tidak dikenal" };
}
async function cfRollback(job) {
  const c = job.ctx;
  const notes = [];
  try {
    if (c.created) {
      const r = await cfApi(job, "DELETE", `/zones/${c.zone.id}/dns_records/${c.created}`);
      notes.push(r.ok ? "record DNS yang baru dibuat sudah dihapus" : "record DNS gagal dihapus otomatis, hapus manual di Cloudflare");
    } else if (c.prev) {
      const r = await cfApi(job, "PATCH", `/zones/${c.zone.id}/dns_records/${c.prev.id}`, { content: c.prev.content, proxied: c.prev.proxied });
      notes.push(r.ok ? "record DNS dikembalikan seperti semula" : "record DNS gagal dikembalikan otomatis, cek di Cloudflare");
    }
  } catch (e) {
    notes.push("pembatalan DNS gagal: " + e.message);
  }
  try {
    if (c.iniWritten) {
      if (c.prevIni == null) fs.unlinkSync(CF_INI);
      else fs.writeFileSync(CF_INI, c.prevIni, { mode: 0o600 });
    }
  } catch (e) {
    // abaikan
  }
  job.done = true;
  return notes;
}

// ---------- Subdomain layanan (GenieACS + aplikasi aplikasi yang terpasang) ----------
const SUB_DEF = { "panel-acs": "ont", bilingku: "billing", noc: "noc", vpsguard: "vps" };
function subServices(d) {
  d = d || loadData();
  // Subdomain GenieACS hanya ditawarkan bila GenieACS terpasang di VPS ini
  const out = genieOn() ? { acs: { label: "GenieACS", port: () => readGenieUiPort() || 3000, def: "acs", stdOnly: false } } : {};
  for (const [id, a] of Object.entries(ADDONS)) {
    if (a.kind !== "aplikasi" || !addonInstalled(d, id) || a.genie) continue;
    // Aplikasi hanya mendengar di 127.0.0.1, jadi subdomainnya dilayani panel lewat port web (80/443)
    out[id] = { label: a.name, port: () => addonPort(id), def: SUB_DEF[id] || id, stdOnly: true, addon: true };
  }
  return out;
}
// Alamat aplikasi aplikasi: subdomain sendiri bila diatur, selain itu path di alamat panel
function addonUrl(d, id) {
  const x = ((d.settings || {}).subdomains || {})[id];
  if (x && x.host && STD_ON) return subUrl(id, x.host);
  return "";
}
function subUrl(svc, host) {
  if (STD_ON && HTTPS_ON) return `https://${host}${portSfx("https")}`;
  if (STD_ON) return `http://${host}${portSfx("http")}`;
  const S = subServices()[svc];
  return S && !S.stdOnly ? `http://${host}:${S.port()}` : `http://${host}`;
}
// Buat / perbarui record A (DNS only) untuk satu nama host
async function cfUpsertA(job, host, ip) {
  const zone = job.ctx.zone;
  const r0 = await cfApi(job, "GET", `/zones/${zone.id}/dns_records?name=${encodeURIComponent(host)}&per_page=100`);
  if (!r0.ok) return { ok: false, detail: "Gagal membaca DNS: " + cfErr(r0), hint: "Pastikan token masih punya izin Zone → DNS → Edit." };
  const recs = r0.result || [];
  if (recs.find((x) => x.type === "CNAME")) return { ok: false, detail: `Sudah ada record CNAME untuk ${host}`, hint: "Hapus record CNAME itu di Cloudflare, atau pakai nama subdomain lain." };
  const as = recs.filter((x) => x.type === "A");
  if (as.length > 1) return { ok: false, detail: `Ada ${as.length} record A untuk ${host}`, hint: "Sisakan satu record A di Cloudflare, atau pakai nama subdomain lain." };
  if (as.length === 1) {
    const a = as[0];
    if (a.content === ip && !a.proxied) return { ok: true, detail: `${host} sudah mengarah ke ${ip}, tidak diubah`, recordId: a.id };
    const r = await cfApi(job, "PATCH", `/zones/${zone.id}/dns_records/${a.id}`, { content: ip, proxied: false });
    if (!r.ok) return { ok: false, detail: "Gagal memperbarui record: " + cfErr(r), hint: "Pastikan token punya izin Zone → DNS → Edit." };
    return { ok: true, detail: `Record A diperbarui: ${host} → ${ip} (DNS only)`, recordId: a.id, prev: { id: a.id, content: a.content, proxied: !!a.proxied } };
  }
  const r = await cfApi(job, "POST", `/zones/${zone.id}/dns_records`, { type: "A", name: host, content: ip, ttl: 1, proxied: false });
  if (!r.ok) return { ok: false, detail: "Gagal membuat record: " + cfErr(r), hint: "Pastikan token punya izin Zone → DNS → Edit." };
  return { ok: true, detail: `Record A dibuat: ${host} → ${ip} (DNS only)`, recordId: r.result.id, created: r.result.id };
}
function cfSubSteps(subs) {
  const SUB_SERVICES = subServices();
  const steps = [
    { key: "token", label: "Cek token", desc: "Token Cloudflare yang tersimpan masih aktif" },
    { key: "ip", label: "IP publik VPS", desc: "Mendeteksi IP publik VPS ini" },
  ];
  for (const svc of Object.keys(SUB_SERVICES)) {
    const host = subs[svc];
    if (!host) continue;
    const L = SUB_SERVICES[svc].label;
    steps.push({ key: "sdns:" + svc, label: `Record ${L}`, desc: `Membuat / memperbarui ${host} (DNS only)` });
    steps.push({ key: "sres:" + svc, label: `Cek ${host}`, desc: `${host} sudah mengarah ke IP VPS` });
  }
  steps.push({ key: "scert", label: "Sertifikat HTTPS", desc: "Sertifikat mencakup semua subdomain (bila HTTPS aktif)" });
  steps.push({ key: "sapply", label: "Terapkan", desc: "Link di dashboard memakai subdomain baru" });
  return steps;
}
async function cfRunSubStep(job, key) {
  const c = job.ctx;
  if (key === "token" || key === "ip") return cfRunStep(job, key);
  if (key.startsWith("sdns:")) {
    const svc = key.slice(5);
    const r = await cfUpsertA(job, job.subs[svc], c.ip);
    c.subRes = c.subRes || {};
    c.subRes[svc] = r;
    return r;
  }
  if (key.startsWith("sres:")) {
    const host = job.subs[key.slice(5)];
    const until = Date.now() + 30000;
    let last = null;
    while (Date.now() < until) {
      last = await dohLookup(host);
      if (last.ips.includes(c.ip)) return { ok: true, detail: `${host} → ${c.ip}` };
      await new Promise((z) => setTimeout(z, 3000));
    }
    return { ok: false, detail: last && last.ips.length ? `${host} masih mengarah ke ${last.ips.join(", ")}` : `${host} belum bisa ditemukan di DNS`, hint: "DNS belum menyebar. Tunggu beberapa menit lalu coba lagi." };
  }
  if (key === "scert") {
    const d = loadData();
    const cf = d.settings.cloudflare;
    const hosts = Object.values(job.subs).filter(Boolean);
    if (!(cf && cf.https && HTTPS_ON) || !hosts.length) return { ok: null, detail: "Dilewati: panel tidak memakai HTTPS" };
    const r = await certExpand(cf.domain, hosts);
    if (r.error) return { ok: false, detail: r.error, hint: "Coba lagi beberapa menit lagi." };
    return { ok: true, detail: `Sertifikat mencakup ${[cf.domain].concat(hosts).join(", ")}` };
  }
  if (key === "sapply") {
    const d = loadData();
    const SUB_SERVICES = subServices(d);
    const s = (d.settings = d.settings || {});
    const old = s.subdomains || {};
    const next = {};
    const notes = [];
    for (const svc of Object.keys(SUB_SERVICES)) {
      const host = job.subs[svc];
      const prev = old[svc];
      if (host) {
        const r = (c.subRes || {})[svc] || {};
        const sameHost = prev && prev.host === host;
        next[svc] = { host, recordId: r.recordId || (prev && prev.recordId) || "", created: !!r.created || !!(sameHost && prev.created) };
        if (svc === "acs") s.genieUrl = subUrl(svc, host);
        notes.push(`${SUB_SERVICES[svc].label}: ${subUrl(svc, host)}`);
      } else if (prev) {
        if (svc === "acs" && s.genieUrl === subUrl(svc, prev.host)) s.genieUrl = "";
        notes.push(`${SUB_SERVICES[svc].label}: subdomain dimatikan`);
      }
      // Record lama buatan panel yang tidak dipakai lagi dihapus
      if (prev && prev.created && prev.recordId && prev.host !== host) {
        const del = await cfApi(job, "DELETE", `/zones/${c.zone.id}/dns_records/${prev.recordId}`);
        notes.push(del.ok ? `record ${prev.host} dihapus` : `record ${prev.host} gagal dihapus (hapus manual di Cloudflare)`);
      }
    }
    s.subdomains = next;
    saveData(d);
    return { ok: true, detail: notes.join(" · ") };
  }
  return { ok: null, detail: "Langkah tidak dikenal" };
}
async function cfRollbackSub(job) {
  const c = job.ctx;
  const notes = [];
  for (const r of Object.values(c.subRes || {})) {
    try {
      if (r.created) {
        const x = await cfApi(job, "DELETE", `/zones/${c.zone.id}/dns_records/${r.created}`);
        notes.push(x.ok ? "record baru dihapus lagi" : "record baru gagal dihapus, cek di Cloudflare");
      } else if (r.prev) {
        const x = await cfApi(job, "PATCH", `/zones/${c.zone.id}/dns_records/${r.prev.id}`, { content: r.prev.content, proxied: r.prev.proxied });
        notes.push(x.ok ? "record dikembalikan" : "record gagal dikembalikan, cek di Cloudflare");
      }
    } catch (e) {
      notes.push("pembatalan DNS gagal: " + e.message);
    }
  }
  job.done = true;
  return notes;
}

// =====================================================================
//  Pembaruan: panel (repo GitHub) dan aplikasi (git / apt)
// =====================================================================
const UPDATE_REPO = process.env.GERBANGKU_UPDATE_REPO || "suwazed-cmyk/gerbangku";
const UPDATE_RAW = process.env.GERBANGKU_UPDATE_RAW || `https://raw.githubusercontent.com/${UPDATE_REPO}/main/panel/server.js`;
const SOURCE_DIR_FILE = path.dirname(DATA_FILE) + "/source-dir";
const UPDATE_FILE = path.dirname(DATA_FILE) + "/update-cache.json";
let UPDATES = null;
try {
  UPDATES = JSON.parse(fs.readFileSync(UPDATE_FILE, "utf8"));
} catch (e) {
  UPDATES = null;
}
function verCmp(a, b) {
  const pa = String(a).split(".").map((x) => parseInt(x, 10) || 0), pb = String(b).split(".").map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < 3; i++) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) > (pb[i] || 0) ? 1 : -1;
  return 0;
}
// Folder repo tempat installer dijalankan (ditulis install-panel.sh)
function sourceDir() {
  try {
    const d = fs.readFileSync(SOURCE_DIR_FILE, "utf8").trim();
    return d && fs.existsSync(d + "/install-panel.sh") ? d : "";
  } catch (e) {
    return "";
  }
}
// CHANGELOG.md: "## 2.22.0" lalu poin "- ..." (garis besar per versi)
function parseChangelog(text) {
  const out = [];
  let cur = null;
  for (const line of String(text || "").split("\n")) {
    const h = line.match(/^##\s*v?([\d.]+)/);
    if (h) { cur = { v: h[1], items: [] }; out.push(cur); continue; }
    const b = line.match(/^\s*[-*]\s+(.+)/);
    if (b && cur && cur.items.length < 6) cur.items.push(b[1].trim().slice(0, 400));
  }
  return out;
}
async function checkPanelUpdate() {
  const out = { current: VERSION, latest: "", available: false, error: "", notes: "", date: "" };
  // raw.githubusercontent.com menyimpan salinan /main sampai ±5 menit. Ambil dulu commit terbaru lewat API,
  // lalu baca berkas pada commit itu (alamatnya unik per commit, jadi selalu versi terbaru).
  let rawUrl = UPDATE_RAW;
  let commit = null;
  if (!process.env.GERBANGKU_UPDATE_RAW) {
    const c = await httpJson("GET", `https://api.github.com/repos/${UPDATE_REPO}/commits/main`, null, { Accept: "application/vnd.github+json" }, 15000);
    if (c.json && c.json.sha) {
      commit = c.json;
      rawUrl = `https://raw.githubusercontent.com/${UPDATE_REPO}/${c.json.sha}/panel/server.js`;
    }
  }
  const r = await httpJson("GET", rawUrl, null, { Range: "bytes=0-6000", Accept: "text/plain" }, 15000);
  const m = r.text && r.text.match(/const VERSION = "([\d.]+)"/);
  if (!m) {
    out.error = r.status ? `GitHub menjawab HTTP ${r.status}` : `Tidak bisa menghubungi GitHub (${r.error || "?"})`;
    return out;
  }
  out.latest = m[1];
  out.available = verCmp(out.latest, VERSION) > 0;
  if (out.available) {
    const cl = await httpJson("GET", rawUrl.replace(/(panel\/)?server\.js$/, "CHANGELOG.md"), null, { Accept: "text/plain" }, 15000);
    if (cl.status === 200) out.changes = parseChangelog(cl.text).filter((x) => verCmp(x.v, VERSION) > 0 && verCmp(x.v, out.latest) <= 0).slice(0, 10);
  }
  if (out.available) {
    const c = commit ? { json: commit } : await httpJson("GET", `https://api.github.com/repos/${UPDATE_REPO}/commits/main`, null, {}, 15000);
    if (c.json && c.json.commit) {
      out.notes = String(c.json.commit.message || "").split("\n")[0].slice(0, 160);
      out.date = (c.json.commit.committer && c.json.commit.committer.date) || "";
    }
  }
  return out;
}
async function checkAddonUpdate(id) {
  const a = ADDONS[id];
  if (a.kind === "aplikasi") {
    const dir = addonDir(id);
    if (!fs.existsSync(dir + "/.git")) return { available: false };
    const f = await run("git", ["-C", dir, "fetch", "-q", "origin"], 30000);
    if (f.code !== 0) return { available: false, error: "git fetch gagal" };
    const n = await run("git", ["-C", dir, "rev-list", "--count", "HEAD..@{u}"]);
    const behind = parseInt(n.out.trim(), 10) || 0;
    const cur = (await run("git", ["-C", dir, "log", "-1", "--format=%h %cs"])).out.trim();
    if (!behind) return { available: false, current: cur };
    const up = (await run("git", ["-C", dir, "log", "-1", "--format=%h %cs|%s", "@{u}"])).out.trim().split("|");
    // Ringkasan dari CHANGELOG.md: versi yang ada di GitHub tetapi belum ada di versi terpasang
    const rem = parseChangelog((await run("git", ["-C", dir, "show", "@{u}:CHANGELOG.md"])).out);
    const loc = new Set(parseChangelog((await run("git", ["-C", dir, "show", "HEAD:CHANGELOG.md"])).out).map((x) => x.v));
    // versi terpasang belum punya CHANGELOG.md: belum bisa dibandingkan, pakai pesan commit saja
    const changes = loc.size ? rem.filter((x) => !loc.has(x.v)).slice(0, 10) : [];
    return { available: true, behind, current: cur, latest: up[0] || "", notes: (up[1] || "").slice(0, 160), changes };
  }
  // Aplikasi sistem: versi paket terpasang vs versi yang tersedia di apt
  const pol = await run("apt-cache", ["policy", id === "wireguard" ? "wireguard-tools" : "zerotier-one"]);
  const inst = (pol.out.match(/Installed:\s*(\S+)/) || [])[1] || "";
  const cand = (pol.out.match(/Candidate:\s*(\S+)/) || [])[1] || "";
  if (!inst || inst === "(none)" || !cand || cand === "(none)") return { available: false };
  return { available: inst !== cand, current: inst, latest: cand };
}
async function checkUpdates() {
  const d = loadData();
  const out = { checkedAt: Date.now(), panel: await checkPanelUpdate(), addons: {} };
  for (const id of Object.keys(ADDONS)) {
    if (!addonInstalled(d, id)) continue;
    try {
      out.addons[id] = await checkAddonUpdate(id);
    } catch (e) {
      out.addons[id] = { available: false, error: e.message };
    }
  }
  // Kabari lewat Telegram sekali per versi baru (panel atau aplikasi)
  const prev = UPDATES || {};
  const fresh = [];
  if (out.panel && out.panel.available && out.panel.latest && !(prev.panel && prev.panel.available && prev.panel.latest === out.panel.latest)) fresh.push(`Panel v${out.panel.latest}`);
  for (const [id, x] of Object.entries(out.addons)) {
    const px = (prev.addons || {})[id];
    if (x && x.available && !(px && px.available && px.latest === x.latest)) fresh.push(`${(ADDONS[id] && ADDONS[id].name) || id}${x.latest ? " " + x.latest : ""}`);
  }
  if (fresh.length && UPDATES) tgEvent(d, "update", `⬆️ <b>PEMBARUAN TERSEDIA</b>\n${fresh.map((x) => "• " + escHtml(x)).join("\n")}\nPerbarui di Pengaturan → Pembaruan atau menu Aplikasi.`);
  UPDATES = out;
  try {
    fs.writeFileSync(UPDATE_FILE, JSON.stringify(out));
  } catch (e) {
    // abaikan
  }
  return out;
}
function updateSummary() {
  const U = UPDATES || {};
  const addons = Object.entries(U.addons || {}).filter(([, x]) => x && x.available).map(([id]) => id);
  return { checkedAt: U.checkedAt || 0, panel: !!(U.panel && U.panel.available), latest: (U.panel && U.panel.latest) || "", addons };
}
// Perbarui panel: git pull di folder repo lalu jalankan ulang installer (panel ikut di-restart)
function selfUpdateSteps() {
  return [
    {
      label: "Periksa folder repo",
      run: async (job) => {
        const src = sourceDir();
        if (!src) return { error: "Folder repo tidak diketahui. Perbarui sekali lewat SSH: cd /root/gerbangku && git pull && bash install-panel.sh" };
        job.src = src;
        const st = await run("git", ["-C", src, "status", "--porcelain", "--untracked-files=no"]);
        if (st.out.trim()) jobLog("Berkas yang diubah manual di repo:\n" + st.out.trim());
        return { detail: src };
      },
    },
    {
      label: "Unduh versi terbaru",
      weight: 2,
      run: async (job) => {
        const src = job.src || sourceDir();
        const r = await runStream("git", ["-C", src, "pull", "--ff-only"], { timeoutMs: 5 * 60 * 1000 });
        if (r.code !== 0) return { error: `git pull gagal (lihat log). Jika ada berkas yang diubah manual, kembalikan dulu: cd ${src} && git checkout -- .` };
        const h = await run("git", ["-C", src, "log", "-1", "--format=%h %cs"]);
        return { detail: "Versi " + h.out.trim() };
      },
    },
    {
      label: "Pasang ulang panel",
      weight: 4,
      run: async (job) => {
        const src = job.src || sourceDir();
        // Panel ikut di-restart oleh installer; proses tetap jalan dan panel menyambung lagi setelah menyala
        const r = await runDetached(job, "selfupdate", `cd '${src.replace(/'/g, "")}' && bash install-panel.sh`, { timeoutMs: 20 * 60 * 1000 });
        if (r.code !== 0) return { error: "Installer gagal (lihat log)." };
        return { detail: "Installer selesai" };
      },
    },
    {
      label: "Selesai",
      run: async () => {
        await checkUpdates().catch(() => {});
        return { detail: `Panel versi ${VERSION}. Muat ulang halaman (Ctrl+F5).` };
      },
    },
  ];
}

// =====================================================================
//  HTTPS panel: satu port untuk http & https
//  - HTTPS aktif: koneksi TLS diteruskan ke router https internal,
//    permintaan http biasa diarahkan (301) ke https://domain:PORT
// =====================================================================
let httpsServer = null;
let httpsPort = 0;
let HTTPS_ON = false;
let HTTPS_DOMAIN = "";
let certMtime = 0;
const PROXY_IPS = new Map(); // port lokal proxy -> IP asli klien
function httpsEnable(domain) {
  return new Promise((resolve, reject) => {
    try {
      const p = certPaths(domain);
      const opts = { cert: fs.readFileSync(p.cert), key: fs.readFileSync(p.key) };
      certMtime = fs.statSync(p.cert).mtimeMs;
      if (httpsServer) {
        httpsServer.setSecureContext(opts);
        HTTPS_ON = true;
        HTTPS_DOMAIN = domain;
        return resolve();
      }
      httpsServer = https.createServer(opts, appHandler);
      httpsServer.on("upgrade", onUpgrade);
      httpsServer.on("error", reject);
      httpsServer.listen(0, "127.0.0.1", () => {
        httpsPort = httpsServer.address().port;
        HTTPS_ON = true;
        HTTPS_DOMAIN = domain;
        resolve();
      });
    } catch (e) {
      reject(e);
    }
  });
}
function httpsDisable() {
  HTTPS_ON = false;
}
function certReloadCheck() {
  if (!HTTPS_ON) return;
  try {
    const m = fs.statSync(certPaths(HTTPS_DOMAIN).cert).mtimeMs;
    if (m !== certMtime) {
      console.log("Sertifikat diperbarui, memuat ulang");
      httpsEnable(HTTPS_DOMAIN).catch((e) => console.error("Muat ulang sertifikat gagal:", e.message));
    }
  } catch (e) {
    // abaikan
  }
}
function frontHandler(sock) {
  sock.on("error", () => {});
  if (!HTTPS_ON) return httpServer.emit("connection", sock);
  // Permintaan dari dalam VPS sendiri (aplikasi, script cek) tidak dialihkan ke https
  const ra = String(sock.remoteAddress || "").replace(/^::ffff:/, "");
  if (ra === "127.0.0.1" || ra === "::1") return peekLocal(sock);
  sock.setTimeout(20000, () => sock.destroy());
  sock.once("data", (buf) => {
    sock.setTimeout(0);
    if (buf[0] !== 0x16) {
      const m = buf.toString("latin1").match(/^[A-Z]+ (\S+) HTTP/);
      const p = m && m[1].startsWith("/") ? m[1] : "/";
      // Laporan Node ID dari script MikroTik tetap dilayani lewat http biasa
      if (p.startsWith("/api/zt/join") || p.startsWith("/.well-known/acme-challenge/")) {
        sock.unshift(buf);
        return httpServer.emit("connection", sock);
      }
      const host = hostOf(buf.toString("latin1"));
      const base = STD_ON ? `https://${host && isOurHost(host) ? host : HTTPS_DOMAIN}${portSfx("https")}` : `https://${HTTPS_DOMAIN}:${PORT}`;
      sock.end(`HTTP/1.1 301 Moved Permanently\r\nLocation: ${base}${p}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`);
      return;
    }
    pipeTls(sock, buf);
  });
}

// Koneksi lokal: TLS tetap diteruskan ke https, http biasa dilayani langsung
function peekLocal(sock) {
  sock.once("data", (buf) => {
    if (buf[0] === 0x16) return pipeTls(sock, buf);
    sock.unshift(buf);
    httpServer.emit("connection", sock);
  });
}

// =====================================================================
//  Aplikasi
//  - sistem   : ZeroTier (memasang zerotier-one di VPS, fitur ada di dalam panel)
//  - aplikasi : Panel ACS, Bilingku (aplikasi PHP terpisah dari repo sendiri,
//               berjalan di 127.0.0.1 dan dibuka lewat path panel, mis. /acs)
// =====================================================================
const ADDON_ROOT = ROOT + "/opt/addons";
const SCRIPTS_DIR = ROOT + "/opt/gerbangku/scripts";
const SYSTEMD_DIR = ROOT + "/etc/systemd/system";
const ADDONS = {
  zerotier: {
    kind: "sistem",
    name: "ZeroTier",
    icon: "hub",
    color: "amber",
    tagline: "Jalur VPN tambahan untuk router RouterOS v7 ARM/ARM64, dikelola langsung dari panel.",
    features: ["Controller ZeroTier di VPS, tanpa web tambahan", "Buat jaringan, atur rentang IP, pool, dan DNS", "Setujui perangkat, ubah IP, beri nama, QR untuk HP", "Rute IP virtual router dibuat otomatis"],
    desc: "Router RouterOS v7 (ARM/ARM64) tersambung lewat ZeroTier selain L2TP. Memasang ZeroTier (controller) di VPS; jaringan, subnet, dan perangkat diatur langsung dari menu ZeroTier di panel.",
    note: "Ringan: hanya paket zerotier-one (±10 MB), terpasang dalam hitungan detik.",
    license: "Controller ZeroTier gratis untuk pemakaian non-komersial; untuk usaha perlu lisensi dari ZeroTier, Inc.",
  },
  bilingku: {
    kind: "aplikasi",
    name: "Bilingku",
    icon: "wallet",
    color: "teal",
    tagline: "Billing PPPoE & Hotspot MikroTik: paket, tagihan, isolir, voucher.",
    features: ["Pelanggan PPPoE, paket, dan jatuh tempo", "Isolir otomatis & halaman pemberitahuan", "Voucher hotspot dan laporan penjualan", "Router dari panel (L2TP/ZeroTier/WireGuard) · Node.js, tanpa PHP"],
    desc: "Billing PPPoE & Hotspot MikroTik: paket, jatuh tempo, isolir otomatis, pembayaran, voucher, laporan. Router bisa diambil dari panel, API lewat VPN. Berjalan dengan Node.js (tanpa PHP); data versi PHP langsung terbaca.",
    repo: process.env.GERBANGKU_REPO_BILINGKU || "https://github.com/suwazed-cmyk/bilingku.git",
    port: 8092,
    path: "/billing",
    db: "data/bilingku.db",
  },
};
ADDONS.acspro = {
  kind: "aplikasi",
  name: "ACS-Pro",
  icon: "box",
  color: "blue",
  tagline: "GenieACS untuk ONT (TR-069) dengan patch IP virtual: Summon lewat NETMAP.",
  features: ["GenieACS 1.2.16 + MongoDB, konfigurasi mode manual siap pakai", "Patch IP virtual: Summon ke ONT di belakang NETMAP", "Rentang IP virtual diatur panel otomatis", "Login cukup di panel · CWMP lewat VPN, tanpa port publik"],
  desc: "ACS (TR-069) untuk ONT/ONU semua merek. ONT melapor ke VPS lewat VPN router, Summon memakai IP virtual. Butuh Ubuntu 22.04/24.04 atau Debian 12 dan CPU dengan dukungan AVX (MongoDB 7).",
  note: "Pemasangan sekitar 10-20 menit (MongoDB dan build GenieACS).",
  license: "AGPL-3.0 (GenieACS yang dimodifikasi).",
  repo: process.env.GERBANGKU_REPO_ACSPRO || "https://github.com/suwazed-cmyk/acspro.git",
  port: 2121,
  path: "/acs",
  installer: "install.sh --addon",
  genie: true,
};
ADDONS.acstr069 = {
  kind: "aplikasi",
  name: "ACS TR-069",
  icon: "box",
  color: "teal",
  tagline: "GenieACS asli (UI bawaan) dengan patch IP virtual, untuk ONT (TR-069).",
  features: ["GenieACS 1.2 resmi dari npm + MongoDB, UI bawaan", "Patch IP virtual: Summon ke ONT di belakang NETMAP", "Konfigurasi mode manual siap pakai", "Login cukup di panel · CWMP lewat VPN, tanpa port publik"],
  desc: "Alternatif ACS-Pro bagi yang terbiasa dengan GenieACS asli: tampilan bawaan, hanya ditambah patch IP virtual yang diatur panel otomatis. Tidak bisa dipasang bersamaan dengan ACS-Pro. Butuh Ubuntu 22.04/24.04 atau Debian 12 dan CPU dengan dukungan AVX (MongoDB 7).",
  note: "Pemasangan sekitar 5-10 menit.",
  license: "GPL-3.0 (konfigurasi) · GenieACS AGPL-3.0.",
  repo: process.env.GERBANGKU_REPO_ACSTR069 || "https://github.com/suwazed-cmyk/acs-tr069.git",
  port: 3000,
  path: "/acs",
  installer: "install.sh --addon",
  genie: true,
};
ADDONS.noc = {
  kind: "aplikasi",
  name: "NOC Monitor",
  icon: "pulse",
  color: "violet",
  tagline: "Monitoring router MikroTik: trafik, CPU, latensi, alert.",
  features: ["SNMP v2c lewat VPN, tanpa port forwarding", "Router dari panel dipilih dari daftar, IP terisi otomatis", "Latensi & packet loss, alert Telegram/webhook", "Login cukup di panel"],
  desc: "Memantau router lewat IP VPN-nya. Saat Tambah router di NOC, router panel dipilih dari daftar; nama dan IP mengikuti panel, dan ikut terhapus bila dihapus di panel. Cukup hidupkan SNMP di tiap MikroTik: /snmp set enabled=yes.",
  note: "Pemasangan kurang dari 1 menit (cukup Python 3).",
  license: "Gratis dipakai, tidak boleh dijual.",
  repo: process.env.GERBANGKU_REPO_NOC || "https://github.com/suwazed-cmyk/noc-monitoring.git",
  port: 2125,
  path: "/noc",
  installer: "install.sh --addon",
  unit: "mikrotik-monitor",
};
const NOC_DIR = ROOT + "/opt/mikrotik-monitor";
function readNocPort() {
  try {
    return Number(JSON.parse(fs.readFileSync(NOC_DIR + "/config.json", "utf8")).web_port) || 0;
  } catch (e) {
    return 0;
  }
}
ADDONS.vpsguard = {
  kind: "aplikasi",
  name: "VPS Guard",
  icon: "shield",
  color: "rose",
  tagline: "Keamanan VPS: serangan SSH, port terbuka, fail2ban, blokir IP, pembaruan.",
  features: ["Serangan & login SSH, IP baru ditandai", "Saran tutup port berdasarkan lalu lintas nyata", "Satu klik: fail2ban, blokir IP, tutup port, pembaruan keamanan", "Setiap tindakan dikonfirmasi & dicatat · login cukup di panel"],
  desc: "Memantau dan mengamankan VPS ini: serangan dan login SSH, port yang terbuka ke internet (dengan saran tutup berdasarkan pemakaian nyata), layanan, dan pembaruan keamanan. Tindakan satu klik: pasang fail2ban, blokir IP, tutup port dari internet, matikan login SSH dengan sandi, pasang pembaruan keamanan.",
  cleanup: [ROOT + "/opt/vps-guard/vpsguard.py", "--hapus-firewall"],
  note: "Pemasangan kurang dari 1 menit (cukup Python 3).",
  license: "Gratis dipakai, tidak boleh dijual.",
  repo: process.env.GERBANGKU_REPO_VPSGUARD || "https://github.com/suwazed-cmyk/vps-guard.git",
  port: 2130,
  path: "/vps",
  installer: "install.sh --addon",
  unit: "vps-guard",
  dataDir: ROOT + "/opt/vps-guard",
  readPort: () => {
    try {
      return Number(JSON.parse(fs.readFileSync(ROOT + "/opt/vps-guard/data/config.json", "utf8")).port) || 0;
    } catch (e) {
      return 0;
    }
  },
};
// Aplikasi GenieACS (ACS-Pro / ACS TR-069) yang terpasang lewat panel; keduanya tidak bisa bersamaan
function genieApp(d) {
  return Object.keys(ADDONS).find((k) => ADDONS[k].genie && addonInstalled(d, k)) || "";
}
// Port aplikasi: ACS-Pro membaca port UI GenieACS dari genieacs.env (installer bisa menggesernya)
function addonPort(id) {
  if (ADDONS[id] && ADDONS[id].genie) return readGenieUiPort() || ADDONS[id].port;
  if (id === "noc") return readNocPort() || ADDONS.noc.port;
  if (ADDONS[id] && ADDONS[id].readPort) return ADDONS[id].readPort() || ADDONS[id].port;
  return ADDONS[id] ? ADDONS[id].port : 0;
}
const RESERVED_PATHS = ["/api", "/index.html", "/.well-known"];
function addonState(d, id) {
  const a = ((d.settings || {}).addons || {})[id] || {};
  return a;
}
function addonInstalled(d, id) {
  return !!addonState(d, id).installed;
}
function addonPath(d, id) {
  return addonState(d, id).path || (ADDONS[id] && ADDONS[id].path) || "";
}
function addonDir(id) {
  return `${ADDON_ROOT}/${id}`;
}
function addonRoutes() {
  const d = loadData();
  const out = [];
  for (const [id, a] of Object.entries(ADDONS)) {
    if (a.kind !== "aplikasi" || !addonInstalled(d, id)) continue;
    out.push({ id, path: addonPath(d, id), port: addonPort(id) });
  }
  return out;
}
// Panel versi lama yang sudah memakai ZeroTier: aplikasi ZeroTier dianggap terpasang
function addonsMigrate(d) {
  d.settings = d.settings || {};
  const A = (d.settings.addons = d.settings.addons || {});
  let ch = false;
  if (!A.zerotier && (ztCfg(d) || d.sites.some(isZt) || fs.existsSync(ZTNET_DIR))) {
    A.zerotier = { installed: true, at: new Date().toISOString(), auto: true };
    ch = true;
  }
  if (!d.settings.addonKey) {
    d.settings.addonKey = crypto.randomBytes(24).toString("hex");
    ch = true;
  }
  return ch;
}
// Proses install/update/lepas berjalan di latar belakang; browser memantau lewat /api/addons/job
const JOB_FILE = path.dirname(DATA_FILE) + "/addon-job.json";
let ADDON_JOB = null;
function jobSave() {
  if (!ADDON_JOB) return;
  try {
    const j = Object.assign({}, ADDON_JOB);
    delete j.req;
    fs.writeFileSync(JOB_FILE + ".tmp", JSON.stringify(j));
    fs.renameSync(JOB_FILE + ".tmp", JOB_FILE);
  } catch (e) {
    // abaikan
  }
}
// Saat panel menyala: proses yang terputus ditandai gagal agar tidak terlihat macet
function jobRestore() {
  // log proses lama (lebih dari 7 hari) dibersihkan
  try {
    for (const f of fs.readdirSync(JOB_DIR)) {
      const fp = JOB_DIR + "/" + f;
      if (Date.now() - fs.statSync(fp).mtimeMs > 7 * 86400 * 1000) fs.unlinkSync(fp);
    }
  } catch (e) {
    // belum ada
  }
  try {
    const j = JSON.parse(fs.readFileSync(JOB_FILE, "utf8"));
    if (!j || !j.steps) return;
    if (!j.done && j.detached && ((ADDONS[j.addon] && (j.action === "install" || j.action === "update")) || j.action === "selfupdate")) {
      const ad = ADDONS[j.addon];
      const steps = j.action === "selfupdate" ? selfUpdateSteps() : ad.kind === "aplikasi" ? appSteps(j.addon, j.action, null) : sysSteps(j.addon, j.action);
      j.resume = true;
      j.log = (j.log || []).concat(["", "== Panel ter-restart, menyambung lagi ke proses yang berjalan"]);
      logActivity(null, `${j.title} dilanjutkan`, "Panel ter-restart, proses dilanjutkan");
      runJob(j, steps).catch((e) => {
        j.done = true;
        j.error = e.message;
      });
      return;
    }
    if (!j.done) {
      const i = Math.max(0, Math.min(j.cur || 0, j.steps.length - 1));
      j.steps[i].state = "bad";
      j.steps[i].detail = "Terputus";
      j.done = true;
      j.ok = false;
      j.interrupted = true;
      j.error = "Panel ter-restart saat proses berjalan (biasanya karena pembaruan paket sistem atau install ulang panel). Klik tombol yang sama lagi: langkah yang sudah selesai akan dilewati.";
      j.log = (j.log || []).concat(["", "== Panel ter-restart, proses terputus"]);
      j.finished = Date.now();
      logActivity(null, `${j.title} terputus`, "Panel ter-restart saat proses berjalan");
    }
    ADDON_JOB = j;
    jobSave();
  } catch (e) {
    // belum ada
  }
}
function jobLog(line) {
  if (!ADDON_JOB) return;
  const t = String(line).replace(/\x1b\[[0-9;?]*[A-Za-z]/g, "").replace(/[\r\b]/g, "").trimEnd();
  if (!t) return;
  // animasi putar installer ("[\]" "[|]" ...) tidak dicatat
  if (/^\s*\[[-|\\/]\]\s*$/.test(t)) return;
  ADDON_JOB.log.push(t);
  ADDON_JOB.lastOut = Date.now();
  if (ADDON_JOB.log.length > 400) ADDON_JOB.log.splice(0, ADDON_JOB.log.length - 400);
}
// Jalankan perintah, alirkan keluaran ke log. Baris "@@PROGRESS n" menggeser progres langkah.
function runStream(cmd, args, opts) {
  return new Promise((resolve) => {
    let p;
    try {
      p = spawn(cmd, args, Object.assign({ env: Object.assign({}, process.env, { DEBIAN_FRONTEND: "noninteractive", LC_ALL: "C.UTF-8", NEEDRESTART_SUSPEND: "1", NEEDRESTART_MODE: "l" }) }, opts || {}));
    } catch (e) {
      jobLog(e.message);
      return resolve({ code: -2 });
    }
    let buf = "";
    const onData = (chunk) => {
      buf += chunk.toString();
      const lines = buf.split("\n");
      buf = lines.pop();
      for (const l of lines) {
        const m = l.match(/@@PROGRESS\s+(\d+)(?:\s+(.*))?/);
        if (m && ADDON_JOB) {
          ADDON_JOB.sub = Math.min(100, parseInt(m[1], 10)) / 100;
          if (m[2]) ADDON_JOB.detail = m[2].trim();
        } else jobLog(l);
      }
    };
    p.stdout && p.stdout.on("data", onData);
    p.stderr && p.stderr.on("data", onData);
    const timer = opts && opts.timeoutMs ? setTimeout(() => { jobLog("Waktu habis, proses dihentikan."); p.kill("SIGKILL"); }, opts.timeoutMs) : null;
    p.on("error", (e) => jobLog(e.code === "ENOENT" ? `Perintah ${cmd} tidak ditemukan` : e.message));
    p.on("close", (code) => {
      if (timer) clearTimeout(timer);
      if (buf) jobLog(buf);
      resolve({ code: code === null ? 1 : code });
    });
  });
}
// needrestart (apt) jangan me-restart panel, VPN, GenieACS, dan aplikasi. Installer resmi ZTNET bahkan
// mengubah needrestart menjadi restart otomatis, sehingga panel ikut mati di tengah pemasangan.
const NEEDRESTART_CONF = ROOT + "/etc/needrestart/conf.d/gerbangku.conf";
function needrestartGuard() {
  try {
    if (!fs.existsSync(path.dirname(path.dirname(NEEDRESTART_CONF)))) return;
    const re = ["gerbangku", "xl2tpd", "(strongswan|ipsec)[^.]*", "genieacs-[^.]*", "addon-[^.]*", "gerbangku-job-[^.]*", "ztnet", "zerotier-one", "wg-quick@[^.]*", "postgresql[^.]*"];
    const text =
      "# Ditulis Gerbangku: needrestart (apt) tidak memunculkan dialog dan tidak me-restart layanan otomatis,\n" +
      "# supaya pemasangan dari panel tidak tertahan dialog \"Pending kernel upgrade\" atau mematikan panel/VPN.\n" +
      "$nrconf{restart} = 'l';\n$nrconf{kernelhints} = 0;\n$nrconf{ucodehint} = 0;\n" +
      re.map((x) => `$nrconf{override_rc}->{qr(^${x}\\.service$)} = 0;`).join("\n") +
      "\n";
    writeIfChanged(NEEDRESTART_CONF, text);
  } catch (e) {
    console.error("needrestart:", e.message);
  }
}
// Jalankan perintah panjang sebagai layanan systemd terpisah: tetap berjalan walau panel di-restart,
// dan panel bisa menyambung lagi ke prosesnya. Keluaran ditulis ke berkas log lalu dibaca bertahap.
const JOB_DIR = path.dirname(DATA_FILE) + "/jobs";
// Dialog terminal (whiptail/dialog) yang muncul di dalam proses pemasangan tidak bisa dijawab dari panel.
// Pemberitahuan (msgbox, mis. "Pending kernel upgrade") ditutup otomatis; dialog lain dicatat di log.
const DIALOG_SEEN = new Set();
async function closeDialogs(unit) {
  const r = await run("pgrep", ["-x", "whiptail|dialog"]);
  for (const pid of r.out.split(/\s+/).filter(Boolean)) {
    let cg = "";
    let args = [];
    try {
      cg = fs.readFileSync(`/proc/${pid}/cgroup`, "utf8");
      args = fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0");
    } catch (e) {
      continue;
    }
    if (!cg.includes(unit)) continue;
    const ti = args.indexOf("--title");
    const title = ti >= 0 ? args[ti + 1] : args.slice(1, 4).join(" ");
    if (args.includes("--msgbox")) {
      try {
        process.kill(parseInt(pid, 10), "SIGTERM");
        jobLog(`Pemberitahuan sistem "${title}" ditutup otomatis (seperti menekan OK).`);
      } catch (e) {
        // sudah selesai
      }
    } else if (!DIALOG_SEEN.has(pid)) {
      DIALOG_SEEN.add(pid);
      jobLog(`PERHATIAN: installer menunggu jawaban di dialog "${title}". Jawab lewat SSH atau hentikan dengan: pkill ${args[0].split("/").pop()}`);
      if (ADDON_JOB) ADDON_JOB.detail = `Menunggu jawaban dialog "${title}"`;
    }
  }
}
function runDetached(job, key, command, opts) {
  opts = opts || {};
  if (!process.env.GERBANGKU_FORCE_DETACH && (DRY_RUN || !fs.existsSync("/run/systemd/system"))) return runStream("bash", ["-c", command], opts);
  return new Promise((resolve) => {
    (async () => {
      const det = (job.detached = job.detached || {});
      let cur = det[key];
      const unitActive = async (u) => /^(active|activating|deactivating)$/.test((await run("systemctl", ["is-active", u])).out.trim());
      if (!cur || (!(await unitActive(cur.unit)) && !fs.existsSync(cur.log))) {
        fs.mkdirSync(JOB_DIR, { recursive: true });
        const unit = `gerbangku-job-${job.id}-${key}`;
        const log = `${JOB_DIR}/${unit}.log`;
        fs.writeFileSync(log, "");
        const wrapped = `(\n${command}\n)\nrc=$?\necho "@@EXIT $rc"`;
        const env = { DEBIAN_FRONTEND: "noninteractive", LC_ALL: "C.UTF-8", NEEDRESTART_SUSPEND: "1", NEEDRESTART_MODE: "l", TERM: "xterm", HOME: "/root", PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" };
        const args = ["--unit=" + unit, "--collect", "--quiet", "-p", "Nice=5", "-p", "OOMScoreAdjust=300", "-p", `StandardOutput=append:${log}`, "-p", `StandardError=append:${log}`];
        for (const [k, v] of Object.entries(env)) args.push("--setenv=" + k + "=" + v);
        if (opts.cwd) args.push("--working-directory=" + opts.cwd);
        args.push("/bin/bash", "-c", wrapped);
        const r = await run("systemd-run", args, 30000);
        if (r.code !== 0) {
          jobLog("systemd-run gagal: " + r.out.trim() + " — dijalankan langsung");
          return resolve(await runStream("bash", ["-c", command], opts));
        }
        cur = det[key] = { unit, log, offset: 0 };
        jobSave();
      } else jobLog(`Menyambung lagi ke proses ${cur.unit} yang masih berjalan`);
      const started = Date.now();
      let buf = "";
      let exit = null;
      let idle = 0;
      while (exit === null) {
        await new Promise((z) => setTimeout(z, 1000));
        let chunk = "";
        try {
          const fd = fs.openSync(cur.log, "r");
          const size = fs.fstatSync(fd).size;
          if (size > cur.offset) {
            const b = Buffer.alloc(Math.min(size - cur.offset, 1024 * 1024));
            fs.readSync(fd, b, 0, b.length, cur.offset);
            cur.offset += b.length;
            chunk = b.toString();
          }
          fs.closeSync(fd);
        } catch (e) {
          // berkas belum ada
        }
        if (chunk) {
          buf += chunk;
          const lines = buf.split(/\r?\n|\r/);
          buf = lines.pop();
          for (const l of lines) {
            const m = l.match(/@@PROGRESS\s+(\d+)(?:\s+(.*))?/);
            const e = l.match(/^@@EXIT (\d+)/);
            if (e) exit = parseInt(e[1], 10);
            else if (m && ADDON_JOB) {
              ADDON_JOB.sub = Math.min(100, parseInt(m[1], 10)) / 100;
              if (m[2]) ADDON_JOB.detail = m[2].trim();
            } else {
              jobLog(l);
              // pesan installer -> progres (hanya maju, tidak mundur)
              for (const [re, pct, text] of opts.map || []) {
                const mm = l.match(re);
                if (mm && ADDON_JOB) {
                  if (pct / 100 >= (ADDON_JOB.sub || 0)) ADDON_JOB.sub = pct / 100;
                  ADDON_JOB.detail = typeof text === "function" ? text(mm) : text;
                  break;
                }
              }
            }
          }
        }
        if (idle % 10 === 9) await closeDialogs(cur.unit);
        if (exit !== null) break;
        // proses sudah berhenti tanpa penanda keluar: anggap gagal
        if (++idle % 5 === 0 && !(await unitActive(cur.unit))) {
          await new Promise((z) => setTimeout(z, 1500));
          try {
            if (/@@EXIT (\d+)/.test(fs.readFileSync(cur.log, "utf8").slice(-200))) continue;
          } catch (e) {
            // abaikan
          }
          jobLog("Proses berhenti tanpa hasil (mungkin kehabisan memori). Cek: journalctl -u " + cur.unit);
          exit = 1;
        }
        if (opts.timeoutMs && Date.now() - started > opts.timeoutMs) {
          jobLog("Waktu habis, proses dihentikan.");
          await run("systemctl", ["stop", cur.unit]);
          exit = 1;
        }
      }
      if (buf && !/^@@EXIT/.test(buf)) jobLog(buf);
      resolve({ code: exit });
    })().catch((e) => {
      jobLog(e.message);
      resolve({ code: 1 });
    });
  });
}
async function runJob(job, steps) {
  ADDON_JOB = job;
  const resume = !!job.resume;
  delete job.resume;
  job.started = job.started || Date.now();
  job.lastOut = Date.now();
  const from = resume ? Math.max(0, Math.min(job.cur || 0, steps.length - 1)) : 0;
  const old = resume && Array.isArray(job.steps) ? job.steps : [];
  job.steps = steps.map((x, i) => (i < from && old[i] ? old[i] : { label: x.label, state: "wait", detail: "" }));
  const total = steps.reduce((a, x) => a + (x.weight || 1), 0);
  let doneW = steps.slice(0, from).reduce((a, x) => a + (x.weight || 1), 0);
  const tick = setInterval(() => {
    const cur = steps[job.cur] || { weight: 0 };
    job.pct = Math.min(99, Math.round(((doneW + (cur.weight || 1) * (job.sub || 0)) / total) * 100));
  }, 300);
  const saver = setInterval(jobSave, 2000);
  for (let i = from; i < steps.length; i++) {
    job.cur = i;
    job.sub = 0;
    job.detail = "";
    job.steps[i].state = "run";
    jobLog(`== ${steps[i].label}`);
    let r;
    try {
      r = await steps[i].run(job);
    } catch (e) {
      r = { error: e.message };
    }
    if (r && r.error) {
      job.steps[i].state = "bad";
      job.steps[i].detail = r.error;
      job.error = r.error;
      jobLog("GAGAL: " + r.error);
      break;
    }
    job.steps[i].state = r && r.skip ? "skip" : "ok";
    job.steps[i].detail = (r && r.detail) || "";
    doneW += steps[i].weight || 1;
  }
  clearInterval(tick);
  clearInterval(saver);
  job.done = true;
  job.ok = !job.error;
  job.pct = job.ok ? 100 : Math.round((doneW / total) * 100);
  job.finished = Date.now();
  logActivity(job.req || null, `${job.title} ${job.ok ? "berhasil" : "gagal"}`, job.ok ? "" : job.error);
  delete job.req;
  jobSave();
  sseSend("job", { id: job.id, ok: job.ok });
  tgEvent(loadData(), "job", job.ok ? `✅ <b>${escHtml(job.title.toUpperCase())}</b>` : `❌ <b>${escHtml(job.title.toUpperCase())} GAGAL</b>\n${escHtml(String(job.error || "").slice(0, 300))}`);
  // Status "pembaruan tersedia" dihitung ulang supaya tanda pembaruan langsung hilang
  if (job.ok && (job.action === "install" || job.action === "update") && UPDATES && UPDATES.addons && job.addon) {
    delete UPDATES.addons[job.addon];
    checkUpdates().then(() => sseSend("data")).catch(() => {});
  }
}
// ---------- Pemeriksaan aplikasi: apakah terpasang dan berjalan dengan benar ----------
function httpCode(opts) {
  return new Promise((resolve) => {
    const rq = http.request(Object.assign({ host: "127.0.0.1", method: "GET", timeout: 5000 }, opts), (r) => {
      r.resume();
      resolve(r.statusCode);
    });
    rq.on("error", () => resolve(0));
    rq.on("timeout", () => {
      rq.destroy();
      resolve(0);
    });
    rq.end();
  });
}
async function addonCheck(id) {
  const a = ADDONS[id];
  const d = loadData();
  const out = [];
  const add = (label, ok, detail, hint) => out.push({ label, ok, detail: detail || "", hint: hint || "" });
  if (id === "wireguard") {
    const v = await run("wg", ["--version"]);
    add("wireguard-tools", v.code === 0, v.code === 0 ? v.out.trim().split(" - ")[0] : "tidak ada", v.code === 0 ? "" : "apt-get install -y wireguard-tools");
    const sv = (await run("systemctl", ["is-active", `wg-quick@${WG_IFACE}`])).out.trim();
    add(`Layanan wg-quick@${WG_IFACE}`, sv === "active", sv || "tidak ada", sv === "active" ? "" : `journalctl -u wg-quick@${WG_IFACE} -n 30`);
    await wgPoll();
    const w = d.settings.wg || {};
    add("Interface " + WG_IFACE, WG_UP, WG_UP ? `${w.vpsIp || "-"} · UDP ${w.port || 51820}` : "tidak menyala", WG_UP ? "" : `systemctl restart wg-quick@${WG_IFACE}`);
    const n = d.sites.filter(isWg);
    const on = n.filter((s) => (WG_PEERS.get(s.wgPub) || {}).online).length;
    add("Router WireGuard", n.length ? on === n.length || null : null, n.length ? `${on} dari ${n.length} tersambung` : "Belum ada router memakai WireGuard", n.length && on < n.length ? `Pastikan port UDP ${w.port || 51820} terbuka di firewall provider VPS` : "");
    return out;
  }
  if (id === "noc") {
    const st = (await run("systemctl", ["is-active", a.unit])).out.trim();
    add("Layanan NOC Monitor", st === "active", st || "tidak ada", st === "active" ? "" : `systemctl restart ${a.unit} · journalctl -u ${a.unit} -n 50`);
    const port = addonPort(id);
    const c = await httpCode({ port, path: "/healthz" });
    add(`Web NOC (port ${port})`, c === 200, c ? `HTTP ${c}` : "Tidak menjawab", c === 200 ? "" : `journalctl -u ${a.unit} -n 50`);
    const pth = addonPath(d, id);
    add(`Alamat ${pth}/ di panel`, !!proxyPathTarget(pth + "/"), "Login cukup di panel", proxyPathTarget(pth + "/") ? "" : "Klik Perbarui");
    let cfg = {};
    try { cfg = JSON.parse(fs.readFileSync(NOC_DIR + "/config.json", "utf8")); } catch (e) { /* belum ada */ }
    const n = (cfg.routers || []).filter((r) => r.managed === "gerbangku").length;
    add("Router dari panel", null, `${n} dari ${d.sites.length} router dipantau NOC`, n < d.sites.length ? "Tambah di NOC: Pengaturan › Router › Tambah Router › Sumber router" : "");
    add("SNMP di router", null, "Hidupkan di tiap MikroTik: /snmp set enabled=yes", "");
    return out;
  }
  if (id === "vpsguard") {
    const st = (await run("systemctl", ["is-active", a.unit])).out.trim();
    add(`Layanan ${a.name}`, st === "active", st || "tidak ada", st === "active" ? "" : `systemctl restart ${a.unit} · journalctl -u ${a.unit} -n 50`);
    const port = addonPort(id);
    const c = await httpCode({ port, path: "/healthz" });
    add(`Web ${a.name} (port ${port})`, c === 200, c ? `HTTP ${c}` : "Tidak menjawab", c === 200 ? "" : `journalctl -u ${a.unit} -n 50`);
    const pth = addonPath(d, id);
    add(`Alamat ${pth}/ di panel`, !!proxyPathTarget(pth + "/"), "Login cukup di panel", proxyPathTarget(pth + "/") ? "" : "Klik Perbarui");
    return out;
  }
  if (a.genie) {
    for (const [u, l] of [["mongod", "MongoDB"]].concat(GENIE_UNITS)) {
      const st = (await run("systemctl", ["is-active", u])).out.trim();
      add(`Layanan ${l}`, st === "active", st || "tidak ada", st === "active" ? "" : `systemctl restart ${u} · journalctl -u ${u} -n 50`);
    }
    const cidr = readGenieCidr();
    add("Patch IP virtual", geniePatched() ? !!cidr : false, geniePatched() ? (cidr ? `Aktif · ${cidr}` : "Terpasang, rentang belum diisi") : "Belum terpasang (GenieACS asli)", geniePatched() ? (cidr ? "" : "Klik Perbarui") : `bash ${addonDir(id)}/tools/virtual-ip.sh build`);
    const port = addonPort(id);
    const c1 = await httpCode({ port, path: "/" });
    add(`UI GenieACS (port ${port})`, c1 > 0 && c1 < 500, c1 ? `HTTP ${c1}` : "Tidak menjawab", c1 > 0 && c1 < 500 ? "" : "journalctl -u genieacs-ui -n 50");
    const pth = addonPath(d, id);
    add(`Alamat ${pth}/ di panel`, !!proxyPathTarget(pth + "/"), proxyPathTarget(pth + "/") ? "Login cukup di panel" : "Belum terdaftar di panel", proxyPathTarget(pth + "/") ? "" : "Klik Perbarui");
    add("URL ACS untuk ONT", true, acsUrlOf(settings(d)) + " (lewat VPN router)");
    return out;
  }
  if (a.kind === "sistem") {
    const z1 = (await run("systemctl", ["is-active", "zerotier-one"])).out.trim();
    add("Layanan zerotier-one", z1 === "active", z1 || "tidak ada", z1 === "active" ? "" : "systemctl restart zerotier-one");
    const st = await ztApi("GET", "/status");
    add("API ZeroTier di VPS", !!st.ok, st.ok ? `Node ${st.json.address} · ${st.json.online ? "online" : "offline"}` : st.error, st.ok ? "" : "Cek: zerotier-cli info");
    if (st.ok && st.json && !st.json.online) out[out.length - 1].ok = null;
    const ctl = await ztApi("GET", "/controller/network");
    add("Controller jaringan", !!ctl.ok, ctl.ok ? `${(ctl.json || []).length} jaringan tersimpan` : ctl.error, ctl.ok ? "" : "systemctl restart zerotier-one");
    if (fs.existsSync(ZTNET_DIR)) add("ZTNET lama", null, "Masih terpasang dan tidak dipakai panel", "Menu ZeroTier → Pindahkan dari ZTNET");
    const zt = d.settings.zt || {};
    if (zt.nwid) {
      const n = await ztApi("GET", `/network/${zt.nwid}`);
      add("Jaringan terhubung", !!(n.ok && n.json && n.json.status === "OK"), n.ok ? `${zt.name || zt.nwid} · status ${n.json.status} · IP VPS ${(n.json.assignedAddresses || []).join(", ") || "-"}` : n.error, "Menu ZeroTier → Hubungkan VPS");
    } else add("Jaringan terhubung", null, "Belum ada jaringan yang dihubungkan", "Menu ZeroTier → Buat jaringan");
    return out;
  }
  const dir = addonDir(id);
  const isNode = isNodeApp(id);
  const okDir = fs.existsSync(dir + (isNode ? "/server.js" : "/index.php"));
  const ver = okDir ? (await run("git", ["-C", dir, "log", "-1", "--format=%h %cs"])).out.trim() : "";
  add("Berkas aplikasi", okDir, okDir ? `${dir}${ver ? " · versi " + ver : ""}${isNode ? " · Node.js" : " · PHP"}` : `${dir} tidak lengkap`, okDir ? "" : "Klik Perbarui atau Install ulang");
  let phpOk = false;
  if (isNode) {
    const nb = await addonNodeBin();
    const nv = nb ? (await run(nb, ["-v"])).out.trim() : "";
    add("Node.js untuk aplikasi", !!nb, nb ? `${nv} · ${nb}` : "Node.js 22.13+ tidak ditemukan", nb ? "" : "Klik Perbarui (Node 22 dipasang otomatis)");
  } else {
    const php = await run("php", ["-r", 'echo PHP_VERSION; foreach (["pdo_sqlite","curl","mbstring"] as $e) if (!extension_loaded($e)) echo " -", $e;']);
    phpOk = php.code === 0 && !/ -/.test(php.out);
    add("PHP", phpOk, php.code === 0 ? "PHP " + php.out.trim().replace(/ -/g, " kurang: ") : "PHP tidak ditemukan", phpOk ? "" : "apt-get install -y php-cli php-sqlite3 php-curl php-mbstring");
  }
  const svc = (await run("systemctl", ["is-active", `addon-${id}`])).out.trim();
  add(`Layanan addon-${id}`, svc === "active", svc || "tidak ada", svc === "active" ? "" : `journalctl -u addon-${id} -n 50`);
  if (a.timer && !isNode) {
    const t = (await run("systemctl", ["is-active", `addon-${id}-${a.timer.unit}.timer`])).out.trim();
    add(a.timer.desc || "Tugas berkala", t === "active", t === "active" ? `Berjalan (${a.timer.every})` : t || "tidak ada", t === "active" ? "" : `systemctl enable --now addon-${id}-${a.timer.unit}.timer`);
  }
  const c1 = await httpCode({ port: a.port, path: "/" });
  add(`Aplikasi menjawab (port ${a.port})`, c1 > 0 && c1 < 500, c1 ? `HTTP ${c1}` : "Tidak menjawab", c1 > 0 && c1 < 500 ? "" : `journalctl -u addon-${id} -n 50`);
  const pth = addonPath(d, id);
  const c2 = await httpCode({ port: a.port, path: "/", headers: { "X-Forwarded-Prefix": pth, "X-Forwarded-Proto": "http" } });
  const route = proxyPathTarget(pth + "/");
  const viaOk = !!route && c2 > 0 && c2 < 500;
  add(`Alamat ${pth}/ di panel`, viaOk, !route ? "Belum terdaftar di panel" : viaOk ? `Diteruskan ke port ${route.port}` : `Diteruskan ke port ${route.port}, tetapi aplikasi tidak menjawab`, !route ? "Klik Perbarui" : viaOk ? "" : `systemctl restart addon-${id}`);
  const w = await run("runuser", ["-u", "www-data", "--", "test", "-w", dir + "/data"]);
  add("Folder data bisa ditulis", w.code === 0, w.code === 0 ? dir + "/data" : "Tidak bisa ditulis oleh www-data", w.code === 0 ? "" : `chown -R www-data:www-data ${dir}/data`);
  if (a.db && !isNode) {
    const q = await run("runuser", ["-u", "www-data", "--", "php", "-r", '$p=new PDO("sqlite:".$argv[1]); echo $p->query("PRAGMA quick_check")->fetchColumn(), " ", round(filesize($argv[1])/1024), " KB";', dir + "/" + a.db]);
    const dbOk = q.code === 0 && /^ok /.test(q.out.trim());
    add("Database SQLite", fs.existsSync(dir + "/" + a.db) ? dbOk : null, fs.existsSync(dir + "/" + a.db) ? (dbOk ? `Sehat · ${q.out.trim().slice(3)}` : q.out.trim().slice(0, 200)) : "Belum dibuat (dibuat saat aplikasi pertama dibuka)", dbOk ? "" : "Klik Perbarui untuk menyiapkan ulang data");
  }
  let link = null;
  try {
    link = JSON.parse(fs.readFileSync(dir + "/data/panel-link.json", "utf8"));
  } catch (e) {
    // belum ada
  }
  const linkOk = !!(link && link.key === d.settings.addonKey && link.prefix === pth);
  add("Penghubung ke panel utama", linkOk, link ? (linkOk ? "Kunci dan alamat cocok" : "Kunci atau alamat tidak cocok") : "panel-link.json tidak ada", linkOk ? "" : "Klik Perbarui");
  if (link && (isNode || phpOk)) {
    // Uji jalur yang sama dengan aplikasi: alamat lokal panel + kunci aplikasi
    const api = await httpJson("GET", String(link.url).replace(/\/$/, "") + "/api/addon/routers", null, { "X-Addon-Key": link.key }, 8000);
    const apiOk = api.status === 200 && api.json && Array.isArray(api.json.routers);
    add("Aplikasi membaca router panel", apiOk, apiOk ? `${api.json.routers.length} router terbaca` : `Gagal (${api.status ? "HTTP " + api.status : api.error})`, apiOk ? "" : "Klik Perbarui, lalu restart panel: systemctl restart gerbangku");
  }
  if (a.nbi) {
    const nb = nbiBase();
    let u;
    try {
      u = new URL(nb + "/devices/?projection=_id&limit=1");
    } catch (e) {
      u = null;
    }
    const c3 = u ? await httpCode({ host: u.hostname, port: u.port || 80, path: u.pathname + u.search }) : 0;
    add("GenieACS NBI", c3 === 200, c3 ? `${nb} · HTTP ${c3}` : `${nb} tidak menjawab`, c3 === 200 ? "" : "systemctl restart genieacs-nbi");
  }
  return out;
}
function writeIfChanged(file, text, mode) {
  try {
    if (fs.readFileSync(file, "utf8") === text) return false;
  } catch (e) {
    // belum ada
  }
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text, mode ? { mode } : undefined);
  return true;
}
// ---------- Runtime Node.js untuk aplikasi aplikasi (node:sqlite butuh Node 22.13+) ----------
const ADDON_NODE_DIR = () => ADDON_ROOT + "/.node";
function isNodeApp(id) {
  return fs.existsSync(addonDir(id) + "/server.js");
}
async function nodeVer(bin) {
  const r = await run(bin, ["-v"]);
  const m = r.out.match(/v(\d+)\.(\d+)/);
  return m ? [+m[1], +m[2]] : null;
}
const nodeOk = (v) => !!v && (v[0] > 22 || (v[0] === 22 && v[1] >= 13));
async function addonNodeBin() {
  for (const b of [process.execPath, ADDON_NODE_DIR() + "/bin/node"]) if (fs.existsSync(b) && nodeOk(await nodeVer(b))) return b;
  return "";
}
function nodeUnits(id, bin) {
  const a = ADDONS[id];
  const dir = addonDir(id);
  return {
    [`addon-${id}.service`]: `[Unit]
Description=Aplikasi ${a.name} (Gerbangku, Node.js)
After=network.target

[Service]
User=www-data
Group=www-data
WorkingDirectory=${dir}
Environment=PORT=${a.port} HOST=127.0.0.1 DATA_DIR=${dir}/data NODE_ENV=production
ExecStart=${bin} --disable-warning=ExperimentalWarning ${dir}/server.js
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
`,
  };
}
function phpUnits(id) {
  const a = ADDONS[id];
  const dir = addonDir(id);
  const units = {};
  units[`addon-${id}.service`] = `[Unit]
Description=Aplikasi ${a.name} (Gerbangku)
After=network.target

[Service]
User=www-data
Group=www-data
WorkingDirectory=${dir}
Environment=PHP_CLI_SERVER_WORKERS=4
ExecStart=/usr/bin/php -d variables_order=EGPCS -S 127.0.0.1:${a.port} -t ${dir} ${dir}/router.php
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
`;
  if (a.timer) {
    units[`addon-${id}-${a.timer.unit}.service`] = `[Unit]
Description=${a.timer.desc} (aplikasi ${a.name})

[Service]
Type=oneshot
User=www-data
Group=www-data
WorkingDirectory=${dir}
ExecStart=/usr/bin/php ${dir}/${a.timer.script}
`;
    units[`addon-${id}-${a.timer.unit}.timer`] = `[Unit]
Description=${a.timer.desc} (aplikasi ${a.name})

[Timer]
OnCalendar=${a.timer.every}
Persistent=true

[Install]
WantedBy=timers.target
`;
  }
  return units;
}
// Pastikan ada Node.js 22.13+ untuk aplikasi; bila Node sistem lebih lama, Node 22 LTS resmi
// dipasang terpisah di /opt/addons/.node (Node milik GenieACS/panel tidak diubah)
async function nodeRuntimeStep(job) {
  const have = await addonNodeBin();
  if (have) return { skip: true, detail: `Node.js ${(await run(have, ["-v"])).out.trim()} sudah ada` };
  const dir = ADDON_NODE_DIR();
  fs.mkdirSync(ADDON_ROOT, { recursive: true });
  const sh = [
    "set -e",
    'A="$(uname -m)"; case "$A" in x86_64) A=x64 ;; aarch64) A=arm64 ;; armv7l) A=armv7l ;; *) echo "Arsitektur $A tidak didukung"; exit 13 ;; esac',
    'U="https://nodejs.org/dist/latest-v22.x"',
    'echo "@@PROGRESS 10 Mencari Node.js 22 LTS"',
    'SUM="$(curl -fsSL --retry 3 "$U/SHASUMS256.txt")"',
    'F="$(printf "%s\n" "$SUM" | awk -v f="linux-$A.tar.xz" \'$2 ~ f"$" {print $2; exit}\')"',
    '[ -n "$F" ] || { echo "Berkas Node.js untuk $A tidak ditemukan"; exit 14; }',
    'echo "@@PROGRESS 25 Mengunduh $F"',
    'T="$(mktemp -d)"; curl -fsSL --retry 3 -o "$T/$F" "$U/$F"',
    'echo "@@PROGRESS 70 Memeriksa checksum"',
    '(cd "$T" && printf "%s\n" "$SUM" | grep " $F\$" | sha256sum -c -)',
    'echo "@@PROGRESS 85 Membuka arsip"',
    `rm -rf "${dir}.new"; mkdir -p "${dir}.new"; tar -xJf "$T/$F" -C "${dir}.new" --strip-components=1`,
    `rm -rf "${dir}"; mv "${dir}.new" "${dir}"; rm -rf "$T"`,
    `echo "@@PROGRESS 100 Node.js $(${dir}/bin/node -v) siap"`,
  ].join("\n");
  const r = await runDetached(job, "nodejs", sh, { timeoutMs: 20 * 60 * 1000 });
  if (r.code !== 0) return { error: "Gagal memasang Node.js 22 untuk aplikasi (lihat log). Cek koneksi VPS ke nodejs.org." };
  const bin = await addonNodeBin();
  return bin ? { detail: `Node.js ${(await run(bin, ["-v"])).out.trim()} dipasang di ${dir}` } : { error: "Node.js terpasang tetapi tidak bisa dijalankan" };
}
function phpInstallSteps(id, req, opts) {
  const a = ADDONS[id];
  const dir = addonDir(id);
  const update = opts && opts.update;
  const steps = [];
  steps.push({
    label: "Periksa sistem",
    weight: 1,
    run: async () => {
      const d = loadData();
      if (!d.settings.addonKey) return { error: "Kunci aplikasi belum ada, restart panel lalu coba lagi" };
      const r = await run("df", ["-Pm", ROOT || "/"]);
      const free = parseInt((r.out.split("\n")[1] || "").split(/\s+/)[3], 10);
      if (free && free < 500) return { error: `Ruang disk tinggal ${free} MB (minimal 500 MB)` };
      return { detail: free ? `Disk kosong ${Math.round(free / 1024)} GB` : "" };
    },
  });
  steps.push({
    label: update ? "Unduh versi terbaru" : "Unduh aplikasi",
    weight: 2,
    run: async () => {
      if (fs.existsSync(dir + "/.git")) {
        const r = await runStream("git", ["-C", dir, "pull", "--ff-only"], { timeoutMs: 5 * 60 * 1000 });
        if (r.code !== 0) return { error: "git pull gagal (lihat log). Jika ada berkas yang diubah manual, kembalikan dulu." };
      } else {
        if (fs.existsSync(dir) && fs.readdirSync(dir).filter((x) => x !== "data").length) return { error: `Folder ${dir} sudah ada tetapi bukan hasil unduhan aplikasi. Pindahkan dulu.` };
        fs.mkdirSync(ADDON_ROOT, { recursive: true });
        const tmp = `${ADDON_ROOT}/.${id}-${Date.now()}`;
        const r = await runStream("git", ["clone", "--depth", "1", a.repo, tmp], { timeoutMs: 5 * 60 * 1000 });
        if (r.code !== 0) return { error: `Gagal mengunduh ${a.repo} (lihat log). Jika repo privat, VPS butuh akses ke repo itu.` };
        // folder data lama (jika ada) dipertahankan
        if (fs.existsSync(dir + "/data")) fs.renameSync(dir + "/data", tmp + "/data.keep");
        fs.rmSync(dir, { recursive: true, force: true });
        fs.renameSync(tmp, dir);
        if (fs.existsSync(dir + "/data.keep")) {
          fs.rmSync(dir + "/data", { recursive: true, force: true });
          fs.renameSync(dir + "/data.keep", dir + "/data");
        }
      }
      const h = await run("git", ["-C", dir, "log", "-1", "--format=%h %cs"]);
      return { detail: h.out.trim() ? `Versi ${h.out.trim()}` : "" };
    },
  });
  steps.push({
    label: "Siapkan runtime",
    weight: 4,
    run: async (job) => {
      if (isNodeApp(id)) return nodeRuntimeStep(job);
      const chk = await run("php", ["-r", 'echo PHP_VERSION, " ", (extension_loaded("pdo_sqlite") && extension_loaded("curl") && extension_loaded("mbstring")) ? "lengkap" : "kurang";']);
      if (chk.code === 0 && /lengkap/.test(chk.out)) return { skip: true, detail: `PHP ${chk.out.split(" ")[0]} sudah ada` };
      needrestartGuard();
      job.detail = "memasang PHP lewat apt";
      job.sub = 0.05;
      // dpkg --configure -a memulihkan paket setengah terpasang (mis. proses sebelumnya terputus);
      // apt menunggu bila sedang dipakai proses lain (update otomatis Ubuntu)
      const sh = [
        "echo '@@PROGRESS 5 memeriksa paket'",
        "dpkg --configure -a",
        "echo '@@PROGRESS 15 apt-get update'",
        "apt-get -o DPkg::Lock::Timeout=300 update -q || exit 11",
        "echo '@@PROGRESS 45 apt-get install php'",
        "apt-get -o DPkg::Lock::Timeout=300 install -y -q php-cli php-sqlite3 php-curl php-mbstring php-xml || exit 12",
        "echo '@@PROGRESS 100 PHP terpasang'",
      ].join("\n");
      const i = await runDetached(job, "php", sh, { timeoutMs: 30 * 60 * 1000 });
      if (i.code === 11) return { error: "apt-get update gagal (lihat log). Cek koneksi internet VPS, lalu coba lagi." };
      if (i.code !== 0) return { error: "Gagal memasang PHP (lihat log). Jika apt sedang dipakai proses lain, tunggu beberapa menit lalu coba lagi." };
      const v = await run("php", ["-r", "echo PHP_VERSION;"]);
      return { detail: `PHP ${v.out.trim()} terpasang` };
    },
  });
  steps.push({
    label: "Siapkan data",
    weight: 1,
    run: async () => {
      const d = loadData();
      fs.mkdirSync(dir + "/data", { recursive: true });
      // Penghubung ke panel utama: alamat lokal + kunci rahasia (hanya dari 127.0.0.1)
      writeIfChanged(dir + "/data/panel-link.json", JSON.stringify({ url: `http://127.0.0.1:${PORT}`, key: d.settings.addonKey, prefix: addonPath(d, id), nbi: nbiBase() }, null, 2), 0o640);
      await run("chown", ["-R", "www-data:www-data", dir + "/data"]);
      await run("chmod", ["750", dir + "/data"]);
      if (!isNodeApp(id) && fs.existsSync(dir + "/bin/setup.php")) {
        const r = await runStream("runuser", ["-u", "www-data", "--", "php", dir + "/bin/setup.php"], { timeoutMs: 5 * 60 * 1000, cwd: dir });
        if (r.code !== 0) return { error: "Setup database gagal (lihat log)" };
      }
      return { detail: "Database siap" };
    },
  });
  steps.push({
    label: "Pasang layanan",
    weight: 1,
    run: async () => {
      let units;
      if (isNodeApp(id)) {
        const bin = await addonNodeBin();
        if (!bin) return { error: "Node.js 22.13+ untuk aplikasi tidak ditemukan" };
        units = nodeUnits(id, bin);
        // Versi PHP lama: hapus timer pencatat (versi Node.js mencatat sendiri)
        for (const n of Object.keys(phpUnits(id))) {
          if (units[n]) continue;
          await run("systemctl", ["disable", "--now", n]);
          try { fs.unlinkSync(`${SYSTEMD_DIR}/${n}`); } catch (e) { /* tidak ada */ }
        }
      } else units = phpUnits(id);
      for (const [n, t] of Object.entries(units)) writeIfChanged(`${SYSTEMD_DIR}/${n}`, t);
      await run("systemctl", ["daemon-reload"]);
      // Layanan oneshot milik timer tidak diaktifkan langsung; timer yang menjalankannya
      const oneshot = a.timer ? `addon-${id}-${a.timer.unit}.service` : "";
      const started = [];
      for (const n of Object.keys(units)) {
        if (n === oneshot) continue;
        await run("systemctl", ["enable", n]);
        const r = await run("systemctl", ["restart", n]);
        if (r.code !== 0 && !DRY_RUN) return { error: `Gagal menjalankan ${n}: ${r.out.trim().slice(0, 200)}` };
        started.push(n);
      }
      return { detail: started.join(", ") };
    },
  });
  steps.push({
    label: "Uji aplikasi",
    weight: 1,
    run: async () => {
      for (let i = 0; i < 15; i++) {
        const code = await new Promise((resolve) => {
          const rq = http.get({ host: "127.0.0.1", port: a.port, path: "/", timeout: 3000 }, (r) => {
            r.resume();
            resolve(r.statusCode);
          });
          rq.on("error", () => resolve(0));
          rq.on("timeout", () => {
            rq.destroy();
            resolve(0);
          });
        });
        if (code && code < 500) return { detail: `Aplikasi menjawab (HTTP ${code})` };
        await new Promise((z) => setTimeout(z, 1000));
      }
      return { error: `Aplikasi tidak menjawab di port ${a.port}. Cek: journalctl -u addon-${id} -n 50` };
    },
  });
  steps.push({
    label: "Aktifkan di panel",
    weight: 1,
    run: async () => {
      const d = loadData();
      const A = (d.settings.addons = d.settings.addons || {});
      A[id] = Object.assign({}, A[id] || {}, { installed: true, path: addonPath(d, id), at: (A[id] && A[id].at) || new Date().toISOString(), updatedAt: new Date().toISOString() });
      saveData(d);
      return { detail: `Dibuka di ${addonPath(d, id)}/` };
    },
  });
  return steps;
}
// ---------- ACS-Pro (GenieACS) sebagai aplikasi ----------
// Panel mengunduh repo acspro ke /opt/addons/acspro, menulis data/panel-link.json, lalu menjalankan
// "install.sh --addon" (MongoDB, GenieACS ber-patch IP virtual, konfigurasi). Rentang IP virtual
// untuk patch diisi panel (genieSync). Kontrak: docs/kontrak-aplikasi.md
function acsproInstallSteps(id, req, opts) {
  const a = ADDONS[id];
  const dir = addonDir(id);
  const update = opts && opts.update;
  return [
    {
      label: "Periksa sistem",
      weight: 1,
      run: async () => {
        const d = loadData();
        if (!d.settings.addonKey) return { error: "Kunci aplikasi belum ada, restart panel lalu coba lagi" };
        let os = "";
        try { os = fs.readFileSync(ROOT + "/etc/os-release", "utf8"); } catch (e) { /* tidak ada */ }
        const code = (os.match(/^VERSION_CODENAME=(.*)$/m) || [])[1] || "";
        if (!DRY_RUN && !["jammy", "noble", "bookworm"].includes(code.replace(/"/g, ""))) return { error: `ACS-Pro butuh Ubuntu 22.04/24.04 atau Debian 12 (MongoDB 7). VPS ini: ${code || "tidak dikenal"}` };
        let cpu = "";
        try { cpu = fs.readFileSync("/proc/cpuinfo", "utf8"); } catch (e) { /* tidak ada */ }
        if (!DRY_RUN && os.length && process.arch === "x64" && cpu && !/\bavx\b/.test(cpu)) return { error: "CPU VPS tidak mendukung AVX, MongoDB 7 tidak bisa berjalan. Minta provider mengaktifkan AVX atau pilih VPS lain." };
        const r = await run("df", ["-Pm", ROOT || "/"]);
        const free = parseInt((r.out.split("\n")[1] || "").split(/\s+/)[3], 10);
        if (free && free < 3000) return { error: `Ruang disk tinggal ${free} MB (minimal 3 GB untuk MongoDB dan GenieACS)` };
        return { detail: free ? `Disk kosong ${Math.round(free / 1024)} GB` : "" };
      },
    },
    {
      label: update ? "Unduh versi terbaru" : "Unduh aplikasi",
      weight: 2,
      run: async () => {
        if (fs.existsSync(dir + "/.git")) {
          const r = await runStream("git", ["-C", dir, "pull", "--ff-only"], { timeoutMs: 5 * 60 * 1000 });
          if (r.code !== 0) return { error: "git pull gagal (lihat log). Jika ada berkas yang diubah manual, kembalikan dulu." };
        } else {
          if (fs.existsSync(dir) && fs.readdirSync(dir).filter((x) => x !== "data").length) return { error: `Folder ${dir} sudah ada tetapi bukan hasil unduhan aplikasi. Pindahkan dulu.` };
          fs.mkdirSync(ADDON_ROOT, { recursive: true });
          const tmp = `${ADDON_ROOT}/.${id}-${Date.now()}`;
          const r = await runStream("git", ["clone", "--depth", "1", a.repo, tmp], { timeoutMs: 5 * 60 * 1000 });
          if (r.code !== 0) return { error: `Gagal mengunduh ${a.repo} (lihat log).` };
          if (fs.existsSync(dir + "/data")) fs.renameSync(dir + "/data", tmp + "/data.keep");
          fs.rmSync(dir, { recursive: true, force: true });
          fs.renameSync(tmp, dir);
          if (fs.existsSync(dir + "/data.keep")) {
            fs.rmSync(dir + "/data", { recursive: true, force: true });
            fs.renameSync(dir + "/data.keep", dir + "/data");
          }
        }
        const h = await run("git", ["-C", dir, "log", "-1", "--format=%h %cs"]);
        return { detail: h.out.trim() ? `Versi ${h.out.trim()}` : "" };
      },
    },
    {
      label: "Siapkan penghubung panel",
      weight: 1,
      run: async () => {
        const d = loadData();
        fs.mkdirSync(dir + "/data", { recursive: true });
        writeIfChanged(dir + "/data/panel-link.json", JSON.stringify({ url: `http://127.0.0.1:${PORT}`, key: d.settings.addonKey, prefix: addonPath(d, id), nbi: nbiBase() }, null, 2), 0o600);
        return { detail: "data/panel-link.json" };
      },
    },
    {
      label: update ? `Perbarui ${a.name}` : "Pasang MongoDB & GenieACS",
      weight: 30,
      run: async (job) => {
        needrestartGuard();
        const r = await runDetached(job, "acspro", `cd ${dir} && bash ${dir}/${a.installer}`, { cwd: dir, timeoutMs: 60 * 60 * 1000 });
        if (r.code !== 0) return { error: `Pemasangan ${a.name} gagal (lihat log). Log lengkap di VPS: /tmp/${id === "acstr069" ? "acs-tr069" : "acspro"}-install.log` };
        return { detail: geniePatched() ? "GenieACS ber-patch IP virtual" : "GenieACS asli (patch gagal dibangun)" };
      },
    },
    {
      label: "Atur IP virtual & jaringan",
      weight: 1,
      run: async () => {
        const d = loadData();
        const A = (d.settings.addons = d.settings.addons || {});
        A[id] = Object.assign({}, A[id] || {}, { installed: true, path: addonPath(d, id), at: (A[id] && A[id].at) || new Date().toISOString(), updatedAt: new Date().toISOString() });
        saveData(d);
        await ensureLoAddr(d);
        await acsFirewall(d);
        const g = await genieSync(d, req);
        if (g.unpatched) return { ok: null, detail: "Patch IP virtual tidak aktif: Summon lewat NETMAP belum bisa", hint: `bash ${dir}/tools/virtual-ip.sh build` };
        return { detail: `Rentang IP virtual: ${readGenieCidr() || "-"}` };
      },
    },
    {
      label: "Uji aplikasi",
      weight: 1,
      run: async () => {
        const port = addonPort(id);
        for (let i = 0; i < 20; i++) {
          const code = await new Promise((resolve) => {
            const rq = http.get({ host: "127.0.0.1", port, path: "/", timeout: 3000 }, (r) => { r.resume(); resolve(r.statusCode); });
            rq.on("error", () => resolve(0));
            rq.on("timeout", () => { rq.destroy(); resolve(0); });
          });
          if (code && code < 500) return { detail: `UI GenieACS menjawab (HTTP ${code}) · dibuka di ${addonPath(loadData(), id)}/` };
          await new Promise((z) => setTimeout(z, 1500));
        }
        return { error: `UI GenieACS tidak menjawab di port ${port}. Cek: journalctl -u genieacs-ui -n 50` };
      },
    },
  ];
}
function acsproRemoveSteps(id, purge) {
  const a = ADDONS[id];
  return [
    {
      label: "Hentikan layanan GenieACS",
      run: async () => {
        // Layanan dan penanda dihapus supaya aplikasi GenieACS lain (ACS-Pro / ACS TR-069) bisa dipasang
        for (const x of ["cwmp", "nbi", "fs", "ui"]) {
          await run("systemctl", ["disable", "--now", `genieacs-${x}`]);
          try { fs.unlinkSync(`${SYSTEMD_DIR}/genieacs-${x}.service`); } catch (e) { /* sudah tidak ada */ }
        }
        await run("systemctl", ["daemon-reload"]);
        try { fs.unlinkSync(ROOT + "/opt/genieacs/.dipasang-oleh"); } catch (e) { /* tidak ada */ }
        return { detail: "Database MongoDB dan pengaturan GenieACS tetap tersimpan" };
      },
    },
    {
      label: purge ? "Hapus folder aplikasi" : "Simpan data",
      run: async () => {
        if (purge) {
          fs.rmSync(addonDir(id), { recursive: true, force: true });
          fs.rmSync(ROOT + "/opt/genieacs-app", { recursive: true, force: true });
          return { detail: `${addonDir(id)} dihapus (database MongoDB tidak dihapus)` };
        }
        return { detail: "Folder aplikasi dan database tetap ada; dipakai lagi jika dipasang ulang" };
      },
    },
    {
      label: "Nonaktifkan di panel",
      run: async () => {
        const d = loadData();
        const A = (d.settings.addons = d.settings.addons || {});
        A[id] = Object.assign({}, A[id] || {}, { installed: false, removedAt: new Date().toISOString() });
        saveData(d);
        await acsFirewall(d);
        return { detail: `${a.name} dilepas` };
      },
    },
  ];
}
// NOC Monitor: unduh & penghubung panel sama seperti ACS-Pro, lalu install.sh --addon (Python bawaan)
function nocInstallSteps(req, opts) {
  const id = "noc";
  const a = ADDONS.noc;
  const dir = addonDir(id);
  const update = opts && opts.update;
  const base = acsproInstallSteps(id, req, opts);
  return [
    {
      label: "Periksa sistem",
      weight: 1,
      run: async () => {
        const d = loadData();
        if (!d.settings.addonKey) return { error: "Kunci aplikasi belum ada, restart panel lalu coba lagi" };
        const py = await run("python3", ["--version"]);
        return { detail: py.code === 0 ? py.out.trim() || py.err.trim() : "Python 3 akan dipasang" };
      },
    },
    base[1],
    base[2],
    {
      label: update ? `Perbarui ${a.name}` : `Pasang ${a.name}`,
      weight: 4,
      run: async (job) => {
        const r = await runDetached(job, "noc", `cd ${dir} && bash ${dir}/${a.installer}`, { cwd: dir, timeoutMs: 15 * 60 * 1000 });
        if (r.code !== 0) return { error: `Pemasangan ${a.name} gagal (lihat log). Cek di VPS: journalctl -u ${a.unit} -n 50` };
        return { detail: `Port lokal ${readNocPort() || a.port}` };
      },
    },
    {
      label: "Daftarkan di panel",
      weight: 1,
      run: async () => {
        const d = loadData();
        const A = (d.settings.addons = d.settings.addons || {});
        A[id] = Object.assign({}, A[id] || {}, { installed: true, path: addonPath(d, id), at: (A[id] && A[id].at) || new Date().toISOString(), updatedAt: new Date().toISOString() });
        saveData(d);
        const c = await httpCode({ port: addonPort(id), path: "/healthz" });
        if (!DRY_RUN && c !== 200) return { ok: null, detail: "NOC belum menjawab", hint: `journalctl -u ${a.unit} -n 50` };
        return { detail: `Buka di ${addonPath(d, id)}/ · router diambil dari panel` };
      },
    },
  ];
}
function nocRemoveSteps(purge) {
  const a = ADDONS.noc;
  return [
    {
      label: "Hentikan NOC Monitor",
      run: async () => {
        await run("systemctl", ["disable", "--now", a.unit]);
        try { fs.unlinkSync(`${SYSTEMD_DIR}/${a.unit}.service`); } catch (e) { /* sudah tidak ada */ }
        await run("systemctl", ["daemon-reload"]);
        return {};
      },
    },
    {
      label: purge ? "Hapus aplikasi dan data" : "Simpan data",
      run: async () => {
        if (purge) {
          fs.rmSync(addonDir("noc"), { recursive: true, force: true });
          fs.rmSync(NOC_DIR, { recursive: true, force: true });
          return { detail: `${NOC_DIR} dihapus (riwayat & pengaturan)` };
        }
        return { detail: `Riwayat & pengaturan tetap di ${NOC_DIR}; dipakai lagi jika dipasang ulang` };
      },
    },
    {
      label: "Nonaktifkan di panel",
      run: async () => {
        const d = loadData();
        const A = (d.settings.addons = d.settings.addons || {});
        A.noc = Object.assign({}, A.noc || {}, { installed: false, removedAt: new Date().toISOString() });
        saveData(d);
        return { detail: `${a.name} dilepas` };
      },
    },
  ];
}
// Aplikasi Python sederhana (VPS Guard): unduh & penghubung panel seperti ACS-Pro, lalu install.sh --addon
function pyAppInstallSteps(id, req, opts) {
  const a = ADDONS[id];
  const dir = addonDir(id);
  const update = opts && opts.update;
  const base = acsproInstallSteps(id, req, opts);
  return [
    {
      label: "Periksa sistem",
      weight: 1,
      run: async () => {
        const d = loadData();
        if (!d.settings.addonKey) return { error: "Kunci aplikasi belum ada, restart panel lalu coba lagi" };
        const py = await run("python3", ["--version"]);
        return { detail: py.code === 0 ? py.out.trim() || py.err.trim() : "Python 3 akan dipasang" };
      },
    },
    base[1],
    base[2],
    {
      label: update ? `Perbarui ${a.name}` : `Pasang ${a.name}`,
      weight: 3,
      run: async (job) => {
        const r = await runDetached(job, id, `cd ${dir} && bash ${dir}/${a.installer}`, { cwd: dir, timeoutMs: 10 * 60 * 1000 });
        if (r.code !== 0) return { error: `Pemasangan ${a.name} gagal (lihat log). Cek di VPS: journalctl -u ${a.unit} -n 50` };
        return { detail: `Port lokal ${addonPort(id)}` };
      },
    },
    {
      label: "Daftarkan di panel",
      weight: 1,
      run: async () => {
        const d = loadData();
        const A = (d.settings.addons = d.settings.addons || {});
        A[id] = Object.assign({}, A[id] || {}, { installed: true, path: addonPath(d, id), at: (A[id] && A[id].at) || new Date().toISOString(), updatedAt: new Date().toISOString() });
        saveData(d);
        const c = await httpCode({ port: addonPort(id), path: "/healthz" });
        if (!DRY_RUN && c !== 200) return { ok: null, detail: `${a.name} belum menjawab`, hint: `journalctl -u ${a.unit} -n 50` };
        return { detail: `Buka di ${addonPath(d, id)}/` };
      },
    },
  ];
}
function pyAppRemoveSteps(id, purge) {
  const a = ADDONS[id];
  return [
    {
      label: `Hentikan ${a.name}`,
      run: async () => {
        await run("systemctl", ["disable", "--now", a.unit]);
        // Aturan firewall milik aplikasi (port ditutup, IP diblokir, penghitung) ikut dihapus
        if (a.cleanup) await run("python3", a.cleanup);
        try { fs.unlinkSync(`${SYSTEMD_DIR}/${a.unit}.service`); } catch (e) { /* sudah tidak ada */ }
        await run("systemctl", ["daemon-reload"]);
        return {};
      },
    },
    {
      label: purge ? "Hapus aplikasi dan data" : "Simpan data",
      run: async () => {
        if (purge) {
          fs.rmSync(addonDir(id), { recursive: true, force: true });
          fs.rmSync(a.dataDir, { recursive: true, force: true });
          return { detail: `${a.dataDir} dihapus` };
        }
        fs.rmSync(addonDir(id), { recursive: true, force: true });
        return { detail: `Data tetap di ${a.dataDir}/data; dipakai lagi jika dipasang ulang` };
      },
    },
    {
      label: "Nonaktifkan di panel",
      run: async () => {
        const d = loadData();
        const A = (d.settings.addons = d.settings.addons || {});
        A[id] = Object.assign({}, A[id] || {}, { installed: false, removedAt: new Date().toISOString() });
        saveData(d);
        return { detail: `${a.name} dilepas` };
      },
    },
  ];
}
// ONT menghubungi CWMP lewat VPN: izinkan port CWMP dari blok IP panel (IP virtual + jaringan VPN)
let ACS_FW = "";
async function acsFirewall(d) {
  const port = genieOn() ? readGenieEnv("GENIEACS_CWMP_PORT") || String(ACS_PORT) : "";
  const want = port ? `${vcfg(d).blockText}:${port}` : "";
  const rule = (k) => { const [src, p] = k.split(":"); return ["INPUT", "-s", src, "-p", "tcp", "--dport", p, "-m", "comment", "--comment", "gerbangku acs", "-j", "ACCEPT"]; };
  if (ACS_FW && ACS_FW !== want) await ipt(["-D"].concat(rule(ACS_FW)));
  if (want && (await ipt(["-C"].concat(rule(want)))).code !== 0) await ipt(["-I"].concat(rule(want)));
  ACS_FW = want;
}
function appSteps(id, action, req, purge) {
  if (id === "noc") return action === "remove" ? nocRemoveSteps(purge) : nocInstallSteps(req, { update: action === "update" });
  if (id === "vpsguard") return action === "remove" ? pyAppRemoveSteps(id, purge) : pyAppInstallSteps(id, req, { update: action === "update" });
  if (ADDONS[id] && ADDONS[id].installer) return action === "remove" ? acsproRemoveSteps(id, purge) : acsproInstallSteps(id, req, { update: action === "update" });
  return action === "remove" ? phpRemoveSteps(id, purge) : phpInstallSteps(id, req, { update: action === "update" });
}
function phpRemoveSteps(id, purge) {
  const a = ADDONS[id];
  const dir = addonDir(id);
  return [
    {
      label: "Hentikan layanan",
      run: async () => {
        for (const n of Object.keys(phpUnits(id))) {
          await run("systemctl", ["disable", "--now", n]);
          try {
            fs.unlinkSync(`${SYSTEMD_DIR}/${n}`);
          } catch (e) {
            // sudah tidak ada
          }
        }
        await run("systemctl", ["daemon-reload"]);
        return {};
      },
    },
    {
      label: purge ? "Hapus aplikasi dan data" : "Simpan data",
      run: async () => {
        if (purge) {
          fs.rmSync(dir, { recursive: true, force: true });
          return { detail: `${dir} dihapus` };
        }
        return { detail: `Data tetap di ${dir}/data (dipakai lagi jika dipasang ulang)` };
      },
    },
    {
      label: "Nonaktifkan di panel",
      run: async () => {
        const d = loadData();
        const A = (d.settings.addons = d.settings.addons || {});
        A[id] = Object.assign({}, A[id] || {}, { installed: false, removedAt: new Date().toISOString() });
        saveData(d);
        return { detail: `${a.name} dilepas` };
      },
    },
  ];
}
function ztInstallSteps() {
  return [
    {
      label: "Periksa sistem",
      weight: 1,
      run: async (job) => {
        const v = await run("zerotier-cli", ["-v"]);
        if (v.code === 0 && v.out.trim()) {
          job.ztHave = true;
          return { detail: `ZeroTier ${v.out.trim()} sudah ada` };
        }
        const a = (await run("dpkg", ["--print-architecture"])).out.trim();
        if (!DRY_RUN && !["amd64", "arm64"].includes(a)) return { error: `Arsitektur ${a || "?"} belum didukung (hanya amd64 dan arm64).` };
        return { detail: `Sistem ${a || "?"}, ZeroTier akan dipasang` };
      },
    },
    {
      label: "Pasang ZeroTier",
      weight: 4,
      run: async (job) => {
        if (job.ztHave) return { skip: true, detail: "Sudah terpasang" };
        needrestartGuard();
        // Repo apt resmi ZeroTier (download.zerotier.com/debian/<codename>), sama seperti install.zerotier.com.
        // Bila repo untuk versi sistem ini belum ada, dipakai repo versi terdekat; bila tetap gagal, installer resmi.
        const sh = [
          "set -e",
          '. /etc/os-release; CODE="${VERSION_CODENAME:-${UBUNTU_CODENAME:-jammy}}"',
          'REPO="http://download.zerotier.com/debian"',
          'echo "@@PROGRESS 5 Memeriksa repo ZeroTier untuk $CODE"',
          'ok_repo() { [ "$(curl -s -o /dev/null -m 15 -w "%{http_code}" "$REPO/$1/dists/$1/InRelease")" = "200" ]; }',
          'if ! ok_repo "$CODE"; then for c in noble jammy bookworm bullseye focal; do if ok_repo "$c"; then echo "Repo $CODE belum ada, memakai $c"; CODE="$c"; break; fi; done; fi',
          'echo "@@PROGRESS 15 Memasang kunci repo"',
          "mkdir -p /usr/share/keyrings",
          "dpkg --configure -a || true",
          "command -v gpg >/dev/null || apt-get -o DPkg::Lock::Timeout=300 install -y -q gnupg",
          'curl -fsSL --retry 3 "https://raw.githubusercontent.com/zerotier/ZeroTierOne/main/doc/contact%40zerotier.com.gpg" | gpg --dearmor --yes -o /usr/share/keyrings/zerotier.gpg',
          'echo "deb [signed-by=/usr/share/keyrings/zerotier.gpg] $REPO/$CODE $CODE main" > /etc/apt/sources.list.d/zerotier.list',
          'echo "@@PROGRESS 35 apt-get update"',
          'if ! apt-get -o DPkg::Lock::Timeout=300 update -q || ! { echo "@@PROGRESS 60 Memasang zerotier-one"; apt-get -o DPkg::Lock::Timeout=300 install -y -q zerotier-one; }; then',
          '  echo "Repo apt gagal, mencoba installer resmi install.zerotier.com"',
          "  rm -f /etc/apt/sources.list.d/zerotier.list",
          '  echo "@@PROGRESS 60 Installer resmi ZeroTier"',
          "  curl -fsSL --retry 3 https://install.zerotier.com | bash",
          "fi",
          'echo "@@PROGRESS 85 Menyalakan layanan"',
          "systemctl enable --now zerotier-one",
          "for i in $(seq 1 30); do [ -f /var/lib/zerotier-one/identity.secret ] && break; sleep 1; done",
          "[ -f /var/lib/zerotier-one/identity.secret ]",
          'echo "@@PROGRESS 100 ZeroTier terpasang: $(zerotier-cli -v 2>/dev/null)"',
        ].join("\n");
        const r = await runDetached(job, "zerotier", sh, { timeoutMs: 15 * 60 * 1000 });
        if (r.code !== 0) return { error: "Gagal memasang ZeroTier (lihat log). Cek koneksi VPS ke download.zerotier.com dan raw.githubusercontent.com, lalu coba lagi." };
        const v = await run("zerotier-cli", ["-v"]);
        return { detail: `ZeroTier ${v.out.trim() || ""} terpasang` };
      },
    },
    {
      label: "Periksa controller",
      weight: 1,
      run: async () => {
        let st;
        for (let i = 0; i < 10; i++) {
          st = await ztApi("GET", "/status");
          if (st.ok) break;
          await new Promise((z) => setTimeout(z, 1000));
        }
        if (!st.ok) return { error: "ZeroTier di VPS belum menjawab: " + st.error };
        const c = await ztApi("GET", "/controller");
        if (!c.ok) return { error: "Fitur controller ZeroTier tidak menjawab: " + c.error };
        return { detail: `Node ${st.json.address} · versi ${st.json.version}` };
      },
    },
    {
      label: "Aktifkan di panel",
      weight: 1,
      run: async () => {
        const d = loadData();
        const A = (d.settings.addons = d.settings.addons || {});
        A.zerotier = Object.assign({}, A.zerotier || {}, { installed: true, at: new Date().toISOString() });
        saveData(d);
        return { detail: "Menu ZeroTier aktif. Buat jaringan di menu ZeroTier." };
      },
    },
  ];
}
// Perbarui ZeroTier lewat apt (repo resmi ZeroTier)
function ztUpgradeSteps() {
  return [
    {
      label: "Perbarui ZeroTier",
      weight: 4,
      run: async (job) => {
        needrestartGuard();
        const before = (await run("zerotier-cli", ["-v"])).out.trim();
        const r = await runDetached(job, "ztup", 'echo "@@PROGRESS 20 apt-get update"\napt-get -o DPkg::Lock::Timeout=300 update -q\necho "@@PROGRESS 60 Memasang versi baru"\napt-get -o DPkg::Lock::Timeout=300 install -y -q --only-upgrade zerotier-one\nsystemctl restart zerotier-one', { timeoutMs: 15 * 60 * 1000 });
        if (r.code !== 0) return { error: "Gagal memperbarui ZeroTier (lihat log)" };
        await new Promise((z) => setTimeout(z, 3000));
        const after = (await run("zerotier-cli", ["-v"])).out.trim();
        return { detail: before === after ? `Sudah versi terbaru (${after})` : `${before} → ${after}` };
      },
    },
    {
      label: "Periksa controller",
      run: async () => {
        const st = await ztApi("GET", "/status");
        if (!st.ok) return { error: "ZeroTier belum menjawab: " + st.error };
        await checkUpdates().catch(() => {});
        return { detail: `Node ${st.json.address} · versi ${st.json.version}` };
      },
    },
  ];
}
// Pindahan dari ZTNET: salin nama perangkat ke panel, lalu lepas ZTNET (opsional PostgreSQL)
function ztnetRemoveSteps(dropDb) {
  return [
    {
      label: "Salin nama dari ZTNET",
      run: async () => {
        if (!fs.existsSync(ZTNET_DIR + "/.env")) return { skip: true, detail: "ZTNET tidak ditemukan" };
        const d = loadData();
        const r = await ztnetImport(d);
        if (r.error) return { error: r.error + " Nyalakan PostgreSQL lalu coba lagi, atau lepas ZTNET tanpa menyalin nama lewat SSH." };
        saveData(d);
        return { detail: `${r.members} nama perangkat disalin${r.networks ? `, ${r.networks} nama jaringan` : ""}` };
      },
    },
    {
      label: "Hapus layanan ZTNET",
      run: async () => {
        const dbUrl = ztnetDbUrl();
        await run("systemctl", ["disable", "--now", "ztnet"]);
        for (const f of [SYSTEMD_DIR + "/ztnet.service.d", SYSTEMD_DIR + "/ztnet.service"]) {
          try {
            fs.rmSync(f, { recursive: true, force: true });
          } catch (e) {
            // abaikan
          }
        }
        await run("systemctl", ["daemon-reload"]);
        fs.rmSync(ZTNET_DIR, { recursive: true, force: true });
        fs.rmSync(ZTNET_DIR + ".lama", { recursive: true, force: true });
        try {
          fs.unlinkSync(ROOT + "/usr/local/bin/ztmkworld");
        } catch (e) {
          // abaikan
        }
        const d = loadData();
        let ch = false;
        if (d.settings.ztnetUrl !== undefined) { delete d.settings.ztnetUrl; ch = true; }
        if (d.settings.subdomains && d.settings.subdomains.zt) { delete d.settings.subdomains.zt; ch = true; }
        if (dbUrl) d.settings.ztnetDbUrl = dbUrl;
        saveData(d);
        return { detail: "Layanan ztnet dan folder /opt/ztnet dihapus. Jaringan ZeroTier tetap utuh." + (ch ? " Link & subdomain ZTNET dihapus dari panel." : "") };
      },
    },
    {
      label: dropDb ? "Hapus database ZTNET" : "Biarkan database",
      weight: 2,
      run: async (job) => {
        const d = loadData();
        const url = d.settings.ztnetDbUrl || "";
        delete d.settings.ztnetDbUrl;
        saveData(d);
        if (!dropDb) return { skip: true, detail: "PostgreSQL dan database ztnet tetap ada" };
        const m = url.match(/^postgres(?:ql)?:\/\/([^:]+):[^@]*@[^/]+\/([\w]+)/);
        const user = m ? m[1] : "ztnet", db = m ? m[2] : "ztnet";
        if (!/^\w+$/.test(user) || !/^\w+$/.test(db)) return { error: "Nama database tidak wajar, dilewati." };
        const sh = [
          `runuser -u postgres -- psql -qc 'DROP DATABASE IF EXISTS "${db}"' || true`,
          `runuser -u postgres -- psql -qc 'DROP ROLE IF EXISTS "${user}"' || true`,
          // PostgreSQL dihapus hanya bila tidak ada database lain yang dipakai
          `OTHER="$(runuser -u postgres -- psql -tAc "select count(*) from pg_database where datname not in ('postgres','template0','template1')" 2>/dev/null || echo 1)"`,
          'if [ "$OTHER" = "0" ]; then echo "@@PROGRESS 50 Menghapus PostgreSQL"; systemctl disable --now postgresql || true; apt-get -o DPkg::Lock::Timeout=300 purge -y -q "postgresql*" && apt-get autoremove -y -q; echo "PostgreSQL dihapus"; else echo "PostgreSQL dipakai database lain ($OTHER), tidak dihapus"; fi',
        ].join("\n");
        const r = await runDetached(job, "pg", sh, { timeoutMs: 15 * 60 * 1000 });
        if (r.code !== 0) return { error: "Gagal menghapus database (lihat log)" };
        const removed = (job.log || []).some((l) => /PostgreSQL dihapus/.test(l));
        return { detail: removed ? "Database ztnet dan PostgreSQL dihapus" : "Database ztnet dihapus (PostgreSQL tetap karena dipakai database lain)" };
      },
    },
  ];
}
function ztRemoveSteps(purge) {
  return [
    {
      label: "Periksa router",
      run: async () => {
        const d = loadData();
        const n = d.sites.filter(isZt).length;
        if (n) return { error: `Masih ada ${n} router yang memakai ZeroTier. Pindahkan ke L2TP atau hapus dulu.` };
        return {};
      },
    },
    {
      label: "Lepas jaringan dari panel",
      run: async () => {
        const d = loadData();
        const z = ztCfg(d);
        if (!z) return { skip: true, detail: "Tidak ada jaringan terhubung" };
        await ztApi("DELETE", `/network/${z.nwid}`);
        delete d.settings.zt;
        saveData(d);
        await ensureLoAddr(d);
        return { detail: `VPS keluar dari ${z.name || z.nwid}` };
      },
    },
    {
      label: purge ? "Hapus ZeroTier dari VPS" : "Biarkan ZeroTier di VPS",
      run: async (job) => {
        if (!purge) return { detail: "ZeroTier tetap terpasang; jaringan di controller tetap tersimpan" };
        if (fs.existsSync(ZTNET_DIR)) {
          await run("systemctl", ["disable", "--now", "ztnet"]);
          fs.rmSync(ZTNET_DIR, { recursive: true, force: true });
        }
        const r = await runDetached(job, "ztpurge", "systemctl disable --now zerotier-one || true\napt-get -o DPkg::Lock::Timeout=300 purge -y -q zerotier-one\nrm -rf /var/lib/zerotier-one /etc/apt/sources.list.d/zerotier.list /usr/share/keyrings/zerotier.gpg", { timeoutMs: 10 * 60 * 1000 });
        if (r.code !== 0) return { error: "Gagal menghapus ZeroTier (lihat log)" };
        return { detail: "ZeroTier dan semua jaringannya dihapus dari VPS" };
      },
    },
    {
      label: "Nonaktifkan di panel",
      run: async () => {
        const d = loadData();
        const A = (d.settings.addons = d.settings.addons || {});
        A.zerotier = Object.assign({}, A.zerotier || {}, { installed: false, removedAt: new Date().toISOString() });
        saveData(d);
        return { detail: "Menu ZeroTier disembunyikan" };
      },
    },
  ];
}
async function addonList(d) {
  const out = [];
  for (const [id, a] of Object.entries(ADDONS)) {
    const st = addonState(d, id);
    const x = { id, kind: a.kind, name: a.name, icon: a.icon, color: a.color || "blue", tagline: a.tagline || "", features: a.features || [], desc: a.desc, note: a.note || "", license: a.license || "", installed: !!st.installed, at: st.at || null, updatedAt: st.updatedAt || null };
    if (a.kind === "aplikasi") {
      x.path = addonPath(d, id);
      x.url = addonUrl(d, id);
      x.repo = a.repo.replace(/\.git$/, "");
      x.port = addonPort(id);
      const dir = addonDir(id);
      x.hasData = fs.existsSync(dir + "/data");
      if (st.installed) {
        const r = await run("systemctl", ["is-active", a.unit || (a.genie ? "genieacs-ui" : `addon-${id}`)]);
        x.running = r.out.trim() === "active" || (DRY_RUN && r.code === 0);
        const g = await run("git", ["-C", dir, "log", "-1", "--format=%h %cs"]);
        x.version = g.code === 0 ? g.out.trim() : "";
      }
    } else {
      x.ztnet = fs.existsSync(ZTNET_DIR + "/.env");
      x.routers = d.sites.filter(id === "wireguard" ? isWg : isZt).length;
    }
    const up = UPDATES && UPDATES.addons && UPDATES.addons[id];
    if (st.installed && up && up.available) x.update = { latest: up.latest || "", behind: up.behind || 0, notes: up.notes || "", changes: up.changes || [] };
    out.push(x);
  }
  return out;
}

// =====================================================================
//  Port standar 80/443 (opsional) dan reverse proxy
//  - 80 : http. Jika HTTPS aktif dialihkan ke https, kecuali laporan MikroTik
//  - 443: https (hanya jika HTTPS aktif), memakai server https internal yang sama
//  - Subdomain layanan (acs.) diteruskan ke GenieACS UI di VPS
//  - Path aplikasi (mis. /acs, /billing) diteruskan ke aplikasi aplikasi di 127.0.0.1
//  Port 8088 tetap hidup sebagai cadangan.
// =====================================================================
let STD_ON = false;
let STD_ERR = "";
let std80 = null;
let std443 = null;
function hostOf(head) {
  const m = String(head).match(/\r\nhost:\s*([^\r\n:]+)/i);
  return m ? m[1].trim().toLowerCase() : "";
}
function reqHost(req) {
  return String(req.headers.host || "").replace(/:\d+$/, "").trim().toLowerCase();
}
// Host milik panel: domain panel dan subdomain layanannya
function isOurHost(h) {
  if (!h) return false;
  const d = loadData();
  const s = d.settings || {};
  if (s.cloudflare && s.cloudflare.domain === h) return true;
  return Object.values(s.subdomains || {}).some((x) => x && x.host === h);
}
// Subdomain yang diteruskan: host -> port lokal
function proxyHostApp(h) {
  if (!STD_ON || !h) return null;
  const subs = (loadData().settings || {}).subdomains || {};
  const S = subServices();
  for (const [svc, x] of Object.entries(subs)) if (x && x.host === h && S[svc]) return { id: (svc === "acs" && genieApp(loadData())) || svc, port: S[svc].port() };
  return null;
}
// ---------- Gerbang login aplikasi ----------
// Aplikasi yang repo-nya memuat gerbangku-app.json dengan "panelLogin": true hanya bisa dibuka setelah
// login panel, kecuali path di "public" (portal pelanggan, callback pembayaran). Panel mengirim tanda login
// bertanda tangan HMAC (kunci aplikasi di data/panel-link.json) agar aplikasi tidak meminta login lagi.
// Kontrak lengkap: docs/kontrak-aplikasi.md
const APP_MANIFEST = new Map();
function appManifest(id) {
  if (!ADDONS[id]) return null;
  const f = addonDir(id) + "/gerbangku-app.json";
  let st;
  try { st = fs.statSync(f); } catch (e) { return null; }
  const c = APP_MANIFEST.get(id);
  if (c && c.mtime === st.mtimeMs) return c.m;
  let m = null;
  try { m = JSON.parse(fs.readFileSync(f, "utf8")); } catch (e) { m = null; }
  APP_MANIFEST.set(id, { mtime: st.mtimeMs, m });
  return m;
}
function appGateOn(id) {
  const m = appManifest(id);
  return !!(m && m.panelLogin === true);
}
// sub = path di dalam aplikasi, misalnya "/portal/123"
function appPublic(id, sub) {
  const m = appManifest(id) || {};
  const list = Array.isArray(m.public) ? m.public : [];
  return list.some((p) => typeof p === "string" && p.startsWith("/") && (sub === p || sub.startsWith(p.endsWith("/") ? p : p + "/")));
}
// Header ke aplikasi: tanda login dari panel (bila sudah login), tanpa header palsu dari luar dan tanpa cookie sesi panel
// Token login UI GenieACS (cookie genieacs-ui-jwt, HS256 dengan GENIEACS_UI_JWT_SECRET)
function genieJwt(user) {
  const secret = readGenieEnv("GENIEACS_UI_JWT_SECRET");
  if (!secret) return "";
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const body = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ username: user, authMethod: "local", iat: Math.floor(Date.now() / 1000) })}`;
  return `${body}.${crypto.createHmac("sha256", secret).update(body).digest("base64url")}`;
}
function appAuthHeaders(headers, user, id) {
  for (const k of Object.keys(headers)) if (k.startsWith("x-gerbangku-")) delete headers[k];
  const jwtApp = !!(id && (appManifest(id) || {}).login === "genieacs-jwt");
  if (headers.cookie) {
    const c = String(headers.cookie).split(";").filter((x) => { const k = x.split("=")[0].trim(); return k !== "gerbangku" && !(jwtApp && user && k === "genieacs-ui-jwt"); }).join(";").trim();
    if (c) headers.cookie = c; else delete headers.cookie;
  }
  if (!user) return;
  // GenieACS tidak membaca header login: panel menyisipkan cookie login GenieACS (akun admin GenieACS)
  if (jwtApp) {
    const t = genieJwt((loadData().settings || {}).genieUser || "admin");
    if (t) headers.cookie = (headers.cookie ? headers.cookie + "; " : "") + `genieacs-ui-jwt=${t}`;
  }
  const key = (loadData().settings || {}).addonKey;
  if (!key) return;
  const ts = String(Math.floor(Date.now() / 1000));
  headers["x-gerbangku-user"] = user;
  headers["x-gerbangku-time"] = ts;
  headers["x-gerbangku-sig"] = crypto.createHmac("sha256", key).update(`${user}\n${ts}`).digest("hex");
}
// Belum login panel: halaman diarahkan ke login panel lalu kembali ke alamat semula; permintaan lain 401
function appLoginRedirect(req, res, next) {
  const html = req.method === "GET" && /text\/html/.test(String(req.headers.accept || ""));
  if (!html) return send(res, 401, { error: "Login panel dulu." });
  res.writeHead(302, { Location: "/?next=" + encodeURIComponent(next), "Cache-Control": "no-store" });
  res.end();
}
// Tiket sekali pakai untuk masuk ke aplikasi di subdomain (cookie panel tidak berlaku lintas subdomain)
const APP_TICKETS = new Map();
function appTicket(host, sess) {
  const t = crypto.randomBytes(24).toString("hex");
  APP_TICKETS.set(t, { host, sess: sess || "", exp: Date.now() + 60000 });
  for (const [k, v] of APP_TICKETS) if (v.exp < Date.now()) APP_TICKETS.delete(k);
  return t;
}
function appTicketUse(t, host) {
  const v = APP_TICKETS.get(t);
  APP_TICKETS.delete(t);
  return v && v.host === host && v.exp >= Date.now() && v.sess && sessions.has(v.sess) ? v.sess : "";
}
function proxyHostTarget(h) {
  const a = proxyHostApp(h);
  return a ? a.port : 0;
}
// Path aplikasi: "/acs/..." -> { port, prefix }
function proxyPathTarget(pathname) {
  for (const a of addonRoutes()) {
    if (pathname === a.path || pathname.startsWith(a.path + "/")) return a;
  }
  return null;
}
function proxyRequest(req, res, port, prefix, user, id) {
  let pathPart = req.url;
  if (prefix) {
    if (pathPart === prefix) {
      res.writeHead(301, { Location: prefix + "/" });
      return res.end();
    }
    pathPart = pathPart.slice(prefix.length) || "/";
  }
  const headers = Object.assign({}, req.headers);
  appAuthHeaders(headers, user, id);
  const proto = req.socket.encrypted ? "https" : "http";
  headers["x-forwarded-for"] = clientIp(req);
  headers["x-forwarded-proto"] = proto;
  headers["x-forwarded-host"] = req.headers.host || "";
  if (prefix) headers["x-forwarded-prefix"] = prefix;
  const inject = !!user && req.method === "GET" && appActive(req);
  if (inject) headers["accept-encoding"] = "identity";
  const up = http.request({ host: "127.0.0.1", port, method: req.method, path: pathPart, headers }, (r) => {
    const h = Object.assign({}, r.headers);
    // Alihkan Location absolut ke path aplikasi
    if (prefix && h.location && h.location.startsWith("/")) h.location = prefix + h.location;
    if (inject && r.statusCode === 200 && /^text\/html/i.test(String(h["content-type"] || "")) && !h["content-encoding"]) {
      const bufs = [];
      r.on("data", (b) => bufs.push(b));
      r.on("end", () => {
        let html = Buffer.concat(bufs).toString("utf8");
        const tag = '<script src="/__gerbangku/aktif.js" defer></script>';
        html = /<\/body>/i.test(html) ? html.replace(/<\/body>(?![\s\S]*<\/body>)/i, tag + "</body>") : html + tag;
        const out = Buffer.from(html, "utf8");
        delete h["transfer-encoding"];
        h["content-length"] = String(out.length);
        res.writeHead(200, h);
        res.end(out);
      });
      r.on("error", () => res.destroy());
      return;
    }
    res.writeHead(r.statusCode || 502, h);
    r.pipe(res);
  });
  up.on("error", (e) => {
    if (!res.headersSent) res.writeHead(502, { "Content-Type": "text/html; charset=utf-8" });
    res.end(`<!doctype html><meta charset="utf-8"><title>Layanan tidak menjawab</title><body style="font-family:system-ui;padding:40px;color:#334"><h2>Layanan belum berjalan</h2><p>Aplikasi di port ${port} tidak menjawab (${String(e.code || e.message)}).</p><p>Cek di VPS: <code>systemctl status</code> layanan aplikasi atau aplikasinya.</p></body>`);
  });
  req.pipe(up);
}
function proxyUpgrade(req, sock, head, port, prefix) {
  const up = net.connect({ host: "127.0.0.1", port }, () => {
    let pathPart = req.url;
    if (prefix && pathPart.startsWith(prefix)) pathPart = pathPart.slice(prefix.length) || "/";
    const lines = [`${req.method} ${pathPart} HTTP/${req.httpVersion}`];
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      const k = req.rawHeaders[i], kl = k.toLowerCase();
      let v = req.rawHeaders[i + 1];
      if (kl.startsWith("x-gerbangku-")) continue;
      if (kl === "cookie") {
        v = String(v).split(";").filter((x) => x.split("=")[0].trim() !== "gerbangku").join(";").trim();
        if (!v) continue;
      }
      lines.push(`${k}: ${v}`);
    }
    up.write(lines.join("\r\n") + "\r\n\r\n");
    if (head && head.length) up.write(head);
    sock.pipe(up);
    up.pipe(sock);
  });
  up.on("error", () => sock.destroy());
  sock.on("error", () => up.destroy());
}
function onUpgrade(req, sock, head) {
  const hp = proxyHostApp(reqHost(req));
  const pn = new URL(req.url, "http://x").pathname;
  if (hp) {
    if (appGateOn(hp.id) && !appPublic(hp.id, pn) && !authed(req)) return sock.destroy();
    return proxyUpgrade(req, sock, head, hp.port, "");
  }
  const a = proxyPathTarget(pn);
  if (a) {
    if (appGateOn(a.id) && !appPublic(a.id, pn.slice(a.path.length) || "/") && !authed(req)) return sock.destroy();
    return proxyUpgrade(req, sock, head, a.port, a.path);
  }
  sock.destroy();
}
// =====================================================================
//  Pintu web ONT: buka web ONT dari internet tanpa tersambung VPN
//  - Tanpa domain: http://IP-VPS:62000-62999, satu port per ONT yang dibuka.
//  - Dengan domain: setiap ONT mendapat subdomain acak <acak>.webont.<domain>
//    (satu record wildcard *.webont.<domain>), lewat port 80, atau 443 bila
//    sertifikat wildcard tersedia (Cloudflare + HTTPS). Bila syarat tidak
//    terpenuhi, otomatis kembali ke cara IP + port.
//  - Port web ONT dideteksi otomatis (http 80, https 443, http 8080, https 8443);
//    ONT yang memaksa HTTPS tetap dibuka lewat http://IP-VPS:port.
//  - Port hanya bisa dipakai lewat tombol di panel / Panel ACS: tombol membuat
//    tiket sekali pakai (60 detik) yang ditukar menjadi cookie kunci.
//  - Kunci kedaluwarsa 30 menit sejak terakhir dipakai, atau saat logout panel.
//  - Cookie dari ONT diberi awalan per port (p8101_...) supaya login ONT yang
//    berbeda tidak saling menimpa walaupun alamatnya sama-sama IP VPS.
// =====================================================================
const gwEsc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;" })[c]);
const GW_TICKET_MS = 60 * 1000;
const GW_IDLE_MS = 30 * 60 * 1000;
const GW_FROM = 62000;
const GW_TO = 62999;
const GW_PROTO = new Map(); // ip ONT -> { proto, port } hasil deteksi
const GW_SLOTS = new Map(); // id (port, atau "h:<label>" untuk subdomain) -> slot
const GW_TICKETS = new Map(); // hash tiket -> { id, exp, sess, by }
// Mode subdomain: status DNS wildcard dan sertifikat
let WEBONT = { base: "", ok: false, at: 0, note: "" };
let WEBONT_CERT = { busy: false, at: 0 };
function certHasHost(domain, host) {
  try {
    const x = new crypto.X509Certificate(fs.readFileSync(certPaths(domain).cert));
    return String(x.subjectAltName || "").split(/,\s*/).includes("DNS:" + host);
  } catch (e) {
    return false;
  }
}
async function gwDomainMode(d, force) {
  const st = settings(d);
  const pub = String(st.publicIp || "").toLowerCase();
  if (!pub || ipToInt(pub) !== null) return { mode: "ip", note: "" };
  if (!STD_ON) return { mode: "ip", note: "Aktifkan Alamat panel (port web) di Pengaturan → Umum agar web ONT memakai subdomain." };
  const base = "webont." + pub;
  const cf = d.settings && d.settings.cloudflare;
  if (force || WEBONT.base !== base || !WEBONT.ok || Date.now() - WEBONT.at > 10 * 60e3) {
    const ip = await realPublicIp();
    const probe = async () => {
      const r = await dohLookup(`cek-${crypto.randomBytes(3).toString("hex")}.${base}`);
      return !!ip && (r.ips || []).includes(ip);
    };
    let ok = await probe();
    if (!ok && ip && cf && cf.token && cf.zoneId && cf.domain === pub) {
      // Cloudflare lewat panel: record wildcard dibuat sendiri (DNS only)
      const job = { token: cf.token };
      const name = `*.${base}`;
      const ex = await cfApi(job, "GET", `/zones/${cf.zoneId}/dns_records?type=A&name=${encodeURIComponent(name)}`);
      if (ex.ok && Array.isArray(ex.result) && ex.result.length) {
        const rec = ex.result[0];
        if (rec.content !== ip || rec.proxied) await cfApi(job, "PATCH", `/zones/${cf.zoneId}/dns_records/${rec.id}`, { content: ip, proxied: false });
      } else if (ex.ok) await cfApi(job, "POST", `/zones/${cf.zoneId}/dns_records`, { type: "A", name, content: ip, ttl: 1, proxied: false, comment: "Gerbangku: web ONT" });
      for (let i = 0; i < 5 && !ok; i++) {
        await new Promise((z) => setTimeout(z, 2000));
        ok = await probe();
      }
      if (ok) logActivity(null, "Record web ONT dibuat", `${name} → ${ip} (Cloudflare, DNS only)`);
    }
    WEBONT = { base, ok, at: Date.now(), note: ok ? "" : `Tambahkan record A *.${base} → ${ip || "IP VPS"} agar web ONT memakai subdomain.` };
  }
  if (!WEBONT.ok) return { mode: "ip", base, note: WEBONT.note };
  let scheme = "http";
  if (cf && cf.https && HTTPS_ON && cf.domain === pub) {
    if (certHasHost(cf.domain, "*." + base)) scheme = "https";
    else if (!WEBONT_CERT.busy && Date.now() - WEBONT_CERT.at > 6 * 3600e3) {
      // Sertifikat wildcard diterbitkan di belakang layar; sementara itu web ONT lewat http
      WEBONT_CERT = { busy: true, at: Date.now() };
      d.settings.webontCert = "*." + base;
      saveData(d);
      const SV = subServices(d);
      const hosts = Object.entries(d.settings.subdomains || {}).filter(([k, x]) => SV[k] && x && x.host).map(([, x]) => x.host);
      certExpand(cf.domain, hosts)
        .then((r) => logActivity(null, r.error ? "Sertifikat web ONT gagal" : "Sertifikat web ONT terbit", r.error || `*.${base}`))
        .catch(() => {})
        .finally(() => { WEBONT_CERT.busy = false; });
    }
  }
  return { mode: "domain", base, scheme };
}
function gwCfg() {
  return { enabled: true, from: GW_FROM, to: GW_TO, count: GW_TO - GW_FROM + 1 };
}
function gwInRange(d, port) {
  return port >= GW_FROM && port <= GW_TO;
}
function gwSiteOf(d, ip) {
  return d.sites.find((s) => {
    const c = parseCidr(s.virtualSubnet);
    return c && inSubnet(ip, c);
  });
}
// IP asli ONT di jaringan router (kebalikan NETMAP), dipakai untuk merapikan tautan absolut
function gwRealIp(site, ip) {
  const real = parseCidr(site.realSubnet);
  const virt = parseCidr(site.virtualSubnet);
  if (!real || !virt) return "";
  return intToIp(real.net + (ipToInt(ip) - virt.net));
}
// Coba satu alamat web ONT: { ok, https: true bila ONT meminta pindah ke HTTPS }
function gwProbe(ip, proto, port) {
  return new Promise((resolve) => {
    const mod = proto === "https" ? https : http;
    const rq = mod.request({ host: ip, port, method: "GET", path: "/", timeout: 6000, rejectUnauthorized: false, headers: { Host: ip, "User-Agent": "Mozilla/5.0" } }, (r) => {
      r.resume();
      const loc = String(r.headers.location || "");
      const m = loc.match(/^https:\/\/[^/:]+(?::(\d+))?/i);
      if (proto === "http" && r.statusCode >= 300 && r.statusCode < 400 && m) return resolve({ ok: false, toHttps: parseInt(m[1], 10) || 443 });
      resolve({ ok: true });
    });
    rq.on("timeout", () => rq.destroy(new Error("ETIMEDOUT")));
    rq.on("error", () => resolve({ ok: false }));
    rq.end();
  });
}
async function gwDetect(ip, force) {
  const c = GW_PROTO.get(ip);
  if (c && !force) return c;
  const tries = [["http", 80], ["https", 443], ["http", 8080], ["https", 8443]];
  for (let i = 0; i < tries.length; i++) {
    const [proto, port] = tries[i];
    const r = await gwProbe(ip, proto, port);
    if (r.ok) { const x = { proto, port }; GW_PROTO.set(ip, x); return x; }
    if (r.toHttps) {
      const h = await gwProbe(ip, "https", r.toHttps);
      if (h.ok) { const x = { proto: "https", port: r.toHttps }; GW_PROTO.set(ip, x); return x; }
    }
  }
  return null;
}
let GW_UFW = "";
async function gwFirewall(c) {
  const want = `${c.from}:${c.to}/tcp`;
  if (GW_UFW === want) return;
  GW_UFW = want;
  const u = await run("ufw", ["status"]);
  if (u.code === 0 && /Status: active/.test(u.out) && !u.out.includes(want)) await run("ufw", ["allow", want]);
}
function gwListen(slot) {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      try {
        gwHandle(slot, req, res);
      } catch (e) {
        console.error("Pintu web ONT:", e.message);
        if (!res.headersSent) gwPage(res, 500, "Terjadi kesalahan", "Pintu web ONT mengalami kesalahan. Coba buka lagi dari panel.");
      }
    });
    srv.on("upgrade", (req, sock) => sock.destroy());
    srv.on("clientError", (e, sock) => sock.destroy());
    srv.once("error", (e) => resolve({ error: e.code || e.message }));
    srv.listen(slot.port, HOST, () => {
      slot.srv = srv;
      resolve({ ok: true });
    });
  });
}
async function gwOpen(d, o) {
  const c = gwCfg(d);
  const ip = String(o.ip || "").trim();
  if (ipToInt(ip) === null) return { error: "IP ONT tidak valid." };
  const site = gwSiteOf(d, ip);
  if (!site) return { error: `IP ${ip} bukan IP virtual router mana pun di panel, jadi web-nya tidak bisa dibuka lewat VPS.` };
  const links = await siteLinks(d);
  if (!links[site.id]) return { error: `Router "${site.name}" sedang tidak tersambung ke VPS, web ONT tidak bisa dibuka.` };
  gwSweep();
  const dm = await gwDomainMode(d);
  const t0 = await gwDetect(ip);
  if (!t0) return { error: `Web ONT ${ip} tidak menjawab di port 80, 443, 8080, maupun 8443. Pastikan ONT menyala dan web-nya aktif.` };
  if (dm.mode === "domain") {
    // Subdomain acak baru setiap kali dibuka; subdomain lama ONT ini ditutup
    for (const x of [...GW_SLOTS.values()]) if (x.ip === ip && x.host) gwClose(x.id);
    const label = crypto.randomBytes(4).toString("hex") + "-" + crypto.randomBytes(3).toString("hex");
    const id = "h:" + label;
    const slot = { id, port: 0, host: `${label}.${dm.base}`, ip, proto: t0.proto, tport: t0.port, real: gwRealIp(site, ip), label: String(o.label || "").slice(0, 80), site: site.id, siteName: site.name, created: Date.now(), keys: new Map(), srv: null };
    GW_SLOTS.set(id, slot);
    const tk = crypto.randomBytes(24).toString("hex");
    GW_TICKETS.set(tokHash(tk), { id, exp: Date.now() + GW_TICKET_MS, sess: o.sess || "", by: o.by || "panel" });
    return { ok: true, port: 0, host: slot.host, site: site.name, url: `${dm.scheme}://${slot.host}${portSfx(dm.scheme)}/__ontgw/${tk}` };
  }
  // Tanpa domain: alamat IP VPS + port (domain bisa dialihkan browser ke https)
  const host = /^\d+\.\d+\.\d+\.\d+$/.test(o.host || "") && o.host !== "127.0.0.1" ? o.host : (await realPublicIp()) || (ipToInt(settings(d).publicIp || "") !== null ? settings(d).publicIp : "");
  if (!host) return { error: "IP publik VPS tidak terdeteksi." };
  let slot = [...GW_SLOTS.values()].find((s) => s.ip === ip && !s.host);
  if (!slot) {
    const t = t0;
    await gwFirewall(c);
    for (let p = c.from; p <= c.to && !slot; p++) {
      if (GW_SLOTS.has(p)) continue;
      const s = { id: p, port: p, ip, proto: t.proto, tport: t.port, real: gwRealIp(site, ip), label: "", site: site.id, siteName: site.name, created: Date.now(), keys: new Map(), srv: null };
      const r = await gwListen(s);
      if (r.ok) {
        GW_SLOTS.set(p, s);
        slot = s;
      } else if (r.error !== "EADDRINUSE" && r.error !== "EACCES") return { error: `Port ${p} tidak bisa dibuka: ${r.error}` };
    }
    if (!slot) return { error: `Semua port ${c.from}-${c.to} sedang dipakai. Tutup web ONT yang tidak dipakai di GenieACS → Web ONT.` };
  }
  if (o.label) slot.label = String(o.label).slice(0, 80);
  const t = crypto.randomBytes(24).toString("hex");
  GW_TICKETS.set(tokHash(t), { id: slot.id, exp: Date.now() + GW_TICKET_MS, sess: o.sess || "", by: o.by || "panel" });
  return { ok: true, port: slot.port, site: site.name, url: `http://${host}:${slot.port}/__ontgw/${t}` };
}
function gwClose(id) {
  const s = GW_SLOTS.get(id);
  if (!s) return false;
  GW_SLOTS.delete(id);
  for (const [k, t] of GW_TICKETS) if (t.id === id) GW_TICKETS.delete(k);
  try {
    if (s.srv) {
      s.srv.close();
      if (s.srv.closeAllConnections) s.srv.closeAllConnections();
    }
  } catch (e) {
    // abaikan
  }
  return true;
}
// Permintaan ke <acak>.webont.<domain>: dilayani pintu web ONT (dipanggil appHandler)
function gwHostRoute(req, res) {
  const h = reqHost(req);
  if (!WEBONT.base || !h.endsWith("." + WEBONT.base)) return false;
  const slot = GW_SLOTS.get("h:" + h.slice(0, -WEBONT.base.length - 1));
  if (!slot) {
    gwPage(res, 403, "Sesi web ONT habis", "Alamat ini hanya bisa dibuka lewat panel, dan sesinya berlaku 30 menit sejak terakhir dipakai. Klik <b>Buka web ONT</b> lagi di panel untuk membuka ONT ini.");
    return true;
  }
  try {
    gwHandle(slot, req, res);
  } catch (e) {
    if (!res.headersSent) gwPage(res, 500, "Terjadi kesalahan", "Pintu web ONT mengalami kesalahan. Coba buka lagi dari panel.");
  }
  return true;
}
const gwKeyOk = (r, n) => n - r.last <= GW_IDLE_MS && (!r.sess || sessions.has(r.sess));
function gwSweep() {
  const n = Date.now();
  for (const [k, t] of GW_TICKETS) if (t.exp < n) GW_TICKETS.delete(k);
  const d = loadData();
  for (const [id, s] of GW_SLOTS) {
    for (const [k, r] of s.keys) if (!gwKeyOk(r, n)) s.keys.delete(k);
    const pending = [...GW_TICKETS.values()].some((t) => t.id === id);
    const gone = !d.sites.some((x) => x.id === s.site);
    if (gone || (!s.keys.size && !pending)) gwClose(id);
  }
}
setInterval(gwSweep, 60 * 1000).unref();
function gwList() {
  gwSweep();
  return [...GW_SLOTS.values()].map((s) => {
    const last = Math.max(s.created, ...[...s.keys.values()].map((r) => r.last));
    return { id: String(s.id), port: s.port, host: s.host || "", ip: s.ip, tport: s.tport, proto: s.proto, label: s.label, site: s.siteName, created: s.created, last, expires: last + GW_IDLE_MS, users: s.keys.size };
  }).sort((a, b) => a.created - b.created);
}
function gwPage(res, code, title, msg) {
  res.writeHead(code, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
  res.end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title><body style="font-family:system-ui,sans-serif;background:#f3f6fa;margin:0;display:grid;place-items:center;min-height:100vh;color:#1e2a3b"><div style="background:#fff;border-radius:14px;padding:28px 30px;max-width:420px;box-shadow:0 6px 24px rgba(20,40,80,.08)"><h2 style="margin:0 0 8px;font-size:19px">${title}</h2><p style="margin:0;color:#4a5668;line-height:1.55">${msg}</p></div></body>`);
}
// Tautan absolut ke ONT (http://IP-ONT/...) dijadikan tautan relatif ke pintu ini
function gwStrip(s, slot) {
  for (const ip of [slot.ip, slot.real].filter(Boolean)) {
    const re = new RegExp(`https?://${ip.replace(/\./g, "\\.")}(?::\\d+)?(?![\\d.:])`, "g");
    s = s.replace(re, (m, off, all) => (all[off + m.length] === "/" ? "" : "/"));
  }
  return s;
}
function gwCookieOut(c, P) {
  const parts = String(c).split(";");
  const first = parts.shift().trim();
  const attrs = parts.map((x) => x.trim()).filter((x) => x && !/^domain=/i.test(x) && !/^secure$/i.test(x) && !/^samesite\s*=\s*none$/i.test(x));
  return [P + first].concat(attrs).join("; ");
}
// Skrip kecil di awal setiap halaman: document.cookie dibaca/ditulis dengan awalan port
function gwInject(s, P) {
  const js = `<script>/*ontgw*/(function(){try{var P=${JSON.stringify(P)},D=Object.getOwnPropertyDescriptor(Document.prototype,"cookie");if(!D||!D.get)return;Object.defineProperty(document,"cookie",{configurable:true,get:function(){return D.get.call(document).split(/;\\s*/).filter(function(c){return c.indexOf(P)===0}).map(function(c){return c.slice(P.length)}).join("; ")},set:function(v){v=String(v).replace(/^\\s+/,"").replace(/;\\s*domain=[^;]*/ig,"").replace(/;\\s*secure(?=;|$)/ig,"");D.set.call(document,P+v)}})}catch(e){}})();</script>`;
  const m = s.match(/<head\b[^>]*>/i) || s.match(/<html\b[^>]*>/i) || s.match(/<!doctype[^>]*>/i);
  if (!m) return js + s;
  const at = m.index + m[0].length;
  return s.slice(0, at) + js + s.slice(at);
}
function gwHandle(slot, req, res) {
  const n = Date.now();
  const u = req.url || "/";
  const CK = slot.host ? "ontgw" : "ontgw" + slot.port;
  if (u.startsWith("/__ontgw/")) {
    const t = u.slice(9).split(/[?#]/)[0];
    if (t === "tutup") {
      const v = getCookie(req, CK);
      if (v) slot.keys.delete(tokHash(v));
      res.setHeader("Set-Cookie", `${CK}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`);
      return gwPage(res, 200, "Web ONT ditutup", "Akses web ONT dari browser ini sudah ditutup. Buka lagi dari panel jika diperlukan.");
    }
    const k = tokHash(t);
    const tk = GW_TICKETS.get(k);
    GW_TICKETS.delete(k);
    if (!tk || tk.id !== slot.id || tk.exp < n) return gwPage(res, 403, "Tautan tidak berlaku", "Tautan ini sudah dipakai atau kedaluwarsa. Klik <b>Buka web ONT</b> lagi di panel.");
    const key = crypto.randomBytes(24).toString("hex");
    slot.keys.set(tokHash(key), { last: n, sess: tk.sess, by: tk.by, ip: clientIp(req) });
    logActivity(req, "Web ONT dibuka", `${slot.label || slot.ip} (${slot.ip}) · ${slot.siteName} · ${slot.host || "port " + slot.port}${tk.by !== "panel" ? " · dari " + tk.by : ""}`);
    res.writeHead(302, { Location: "/", "Set-Cookie": `${CK}=${key}; HttpOnly; SameSite=Lax; Path=/`, "Cache-Control": "no-store" });
    return res.end();
  }
  const v = getCookie(req, CK);
  const rec = v && slot.keys.get(tokHash(v));
  if (!rec || !gwKeyOk(rec, n)) {
    if (rec) slot.keys.delete(tokHash(v));
    return gwPage(res, 403, "Sesi web ONT habis", "Alamat ini hanya bisa dibuka lewat panel, dan sesinya berlaku 30 menit sejak terakhir dipakai. Klik <b>Buka web ONT</b> lagi di panel untuk membuka ONT ini.");
  }
  rec.last = n;
  gwProxy(slot, req, res);
}
function gwProxy(slot, req, res) {
  // Mode port: cookie ONT diberi awalan per port. Mode subdomain: setiap ONT punya host sendiri, cookie apa adanya
  const P = slot.host ? "" : `p${slot.port}_`;
  const self = req.headers.host || "";
  const sch = slot.proto || "http";
  const tgt = (sch === "http" && slot.tport === 80) || (sch === "https" && slot.tport === 443) ? slot.ip : `${slot.ip}:${slot.tport}`;
  const skip = new Set(["host", "cookie", "accept-encoding", "connection", "keep-alive", "proxy-connection", "upgrade", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-real-ip"]);
  const headers = {};
  for (const [k, val] of Object.entries(req.headers)) if (!skip.has(k)) headers[k] = val;
  headers.host = tgt;
  headers["accept-encoding"] = "identity";
  for (const h of ["origin", "referer"]) if (headers[h]) headers[h] = String(headers[h]).split(`http://${self}`).join(`${sch}://${tgt}`).split(`https://${self}`).join(`${sch}://${tgt}`);
  const ck = [];
  for (const part of String(req.headers.cookie || "").split(";")) {
    const s = part.trim();
    if (!s || /^ontgw\d*=/.test(s) || /^gerbangku=/.test(s)) continue;
    if (s.startsWith(P)) ck.push(s.slice(P.length));
  }
  if (ck.length) headers.cookie = ck.join("; ");
  const mod = sch === "https" ? https : http;
  const up = mod.request({ host: slot.ip, port: slot.tport, method: req.method, path: req.url, headers, timeout: 30000, rejectUnauthorized: false }, (r) => {
    // ONT tiba-tiba meminta HTTPS: pintu pindah ke HTTPS, browser tetap di http://IP-VPS:port
    const loc0 = String(r.headers.location || "");
    const hm = sch === "http" && r.statusCode >= 300 && r.statusCode < 400 && loc0.match(/^https:\/\/([^/:]+)(?::(\d+))?(\/[^]*)?$/i);
    if (hm && (hm[1] === slot.ip || hm[1] === slot.real)) {
      r.resume();
      slot.proto = "https";
      slot.tport = parseInt(hm[2], 10) || 443;
      GW_PROTO.set(slot.ip, { proto: slot.proto, port: slot.tport });
      res.writeHead(302, { Location: hm[3] || "/", "Cache-Control": "no-store" });
      return res.end();
    }
    const drop = new Set(["content-security-policy", "content-security-policy-report-only", "strict-transport-security", "connection", "keep-alive", "transfer-encoding", "content-length"]);
    const h = {};
    for (const [k, val] of Object.entries(r.headers)) if (!drop.has(k)) h[k] = val;
    if (r.headers["set-cookie"]) h["set-cookie"] = r.headers["set-cookie"].map((c) => gwCookieOut(c, P));
    if (h.location) h.location = gwStrip(String(h.location), slot);
    const ct = String(r.headers["content-type"] || "");
    const html = /text\/html|application\/xhtml/i.test(ct);
    const text = html || /javascript|ecmascript|text\/css|json|xml|text\/plain/i.test(ct);
    const enc = String(r.headers["content-encoding"] || "identity").toLowerCase();
    const code = r.statusCode || 502;
    if (!text || enc !== "identity" || req.method === "HEAD" || code === 204 || code === 304) {
      if (r.headers["content-length"] !== undefined) h["content-length"] = r.headers["content-length"];
      res.writeHead(code, h);
      return r.pipe(res);
    }
    const chunks = [];
    let size = 0;
    r.on("data", (c) => {
      size += c.length;
      if (size <= 16 * 1024 * 1024) chunks.push(c);
    });
    r.on("end", () => {
      let s = Buffer.concat(chunks).toString("latin1");
      s = gwStrip(s, slot);
      if (html && P) s = gwInject(s, P);
      const b = Buffer.from(s, "latin1");
      h["content-length"] = b.length;
      res.writeHead(code, h);
      res.end(b);
    });
    r.on("error", () => res.destroy());
  });
  up.on("timeout", () => up.destroy(new Error("ETIMEDOUT")));
  up.on("error", (e) => {
    if (res.headersSent) return res.destroy();
    GW_PROTO.delete(slot.ip);
    gwPage(res, 502, "ONT tidak menjawab", `Web ONT di ${gwEsc(tgt)} (router ${gwEsc(slot.siteName)}) tidak menjawab: ${gwEsc(String(e.code || e.message))}. Pastikan ONT menyala, lalu buka lagi dari panel.`);
  });
  req.pipe(up);
}

// Kirim koneksi TLS ke server https internal (dipakai port 443 dan 8088)
function pipeTls(sock, buf) {
  sock.pause();
  const remote = sock.remoteAddress;
  let key = 0;
  const up = net.connect({ host: "127.0.0.1", port: httpsPort }, () => {
    key = up.localPort;
    PROXY_IPS.set(key, remote);
    up.write(buf);
    sock.pipe(up);
    up.pipe(sock);
    sock.resume();
  });
  up.on("error", () => sock.destroy());
  up.on("close", () => {
    if (key) PROXY_IPS.delete(key);
    sock.destroy();
  });
  sock.on("close", () => up.destroy());
}
function handler80(sock) {
  sock.on("error", () => {});
  if (!HTTPS_ON) return httpServer.emit("connection", sock);
  sock.setTimeout(20000, () => sock.destroy());
  sock.once("data", (buf) => {
    sock.setTimeout(0);
    const head = buf.toString("latin1");
    const m = head.match(/^[A-Z]+ (\S+) HTTP/);
    const p = m && m[1].startsWith("/") ? m[1] : "/";
    const host = hostOf(head);
    // Laporan MikroTik dan verifikasi Let's Encrypt tetap http; akses lewat IP juga tetap http
    if (p.startsWith("/api/zt/join") || p.startsWith("/.well-known/acme-challenge/") || !isOurHost(host)) {
      sock.unshift(buf);
      return httpServer.emit("connection", sock);
    }
    sock.end(`HTTP/1.1 301 Moved Permanently\r\nLocation: https://${host}${portSfx("https")}${p}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`);
  });
}
function handler443(sock) {
  sock.on("error", () => {});
  if (!HTTPS_ON) return sock.destroy();
  sock.once("data", (buf) => {
    if (buf[0] !== 0x16) return sock.destroy();
    pipeTls(sock, buf);
  });
}
function listenPort(port, fn) {
  return new Promise((resolve) => {
    const srv = net.createServer(fn);
    srv.once("error", (e) => resolve({ error: e.code === "EADDRINUSE" ? `Port ${port} sudah dipakai aplikasi lain` : e.code === "EACCES" ? `Tidak punya izin membuka port ${port}` : e.message }));
    srv.listen(port, HOST, () => resolve({ srv }));
  });
}
// Port "alamat tanpa port": bawaan 80 (http) dan 443 (https), bisa diganti di Pengaturan
const stdDef = (k) => (DRY_RUN ? (k === "https" ? STD_HTTPS : STD_HTTP) : k === "https" ? 443 : 80);
function stdConf(d) {
  const s = (d && d.settings) || {};
  return { http: parseInt(s.stdHttp, 10) || stdDef("http"), https: parseInt(s.stdHttps, 10) || stdDef("https") };
}
let STD_PORTS = { http: 0, https: 0 }; // port yang sedang dipakai
// ":port" di alamat bila bukan port standar
const portSfx = (k) => (STD_PORTS[k] && STD_PORTS[k] !== stdDef(k) ? `:${STD_PORTS[k]}` : "");
function stdPortCheck(d, http, https) {
  for (const [k, v] of [["HTTP", http], ["HTTPS", https]]) {
    if (!Number.isInteger(v) || v < 1 || v > 65535) return `Port ${k} harus angka 1-65535.`;
    if (v === PORT) return `Port ${v} dipakai panel sendiri (cadangan).`;
    const special = [22, 25, 53, 500, 1701, 3000, 4500, 5432, 7547, 7557, 7567, 9993, 27017];
    if (special.includes(v)) return `Port ${v} dipakai layanan lain di VPS (SSH, VPN, atau aplikasi).`;
    if (v >= FWD_AUTO_START && v < FWD_AUTO_START + 5000 && usedPublicPorts(d).has(v)) return `Port ${v} sudah dipakai port forwarding router.`;
  }
  if (http === https) return "Port HTTP dan HTTPS tidak boleh sama.";
  return null;
}
// Port 80/443 aktif secara bawaan; hanya mati bila admin mematikannya di Pengaturan
function stdWanted(d) {
  return !(d && d.settings && d.settings.stdPorts === false);
}
async function stdPortsStart(ports) {
  if (STD_ON) return { ok: true };
  const P = ports || stdConf(loadData());
  const a = await listenPort(P.http, handler80);
  if (a.error) return { error: a.error };
  const b = await listenPort(P.https, handler443);
  if (b.error) {
    a.srv.close();
    return { error: b.error };
  }
  std80 = a.srv;
  std443 = b.srv;
  STD_PORTS = { http: P.http, https: P.https };
  STD_ON = true;
  STD_ERR = "";
  return { ok: true };
}
function stdPortsStop() {
  if (std80) std80.close();
  if (std443) std443.close();
  std80 = std443 = null;
  STD_PORTS = { http: 0, https: 0 };
  STD_ON = false;
}
// Cek port 80/443 bisa dipakai, tanpa mengubah apa pun
async function stdPortsProbe(ports) {
  const P = ports || stdConf(loadData());
  const out = [];
  for (const port of [P.http, P.https]) {
    if (STD_ON && (port === STD_PORTS.http || port === STD_PORTS.https)) continue; // sedang dipakai panel sendiri
    const r = await listenPort(port, () => {});
    if (r.error) out.push(r.error);
    else await new Promise((z) => r.srv.close(z));
  }
  return out.length ? { error: out.join("; ") } : { ok: true };
}

// Terbitkan ulang sertifikat agar mencakup subdomain layanan (lewat Cloudflare DNS)
async function certExpand(domain, hosts) {
  if (!fs.existsSync(CF_INI)) return { error: "Token Cloudflare untuk sertifikat tidak ditemukan. Aktifkan ulang HTTPS di Domain & HTTPS." };
  const args = ["certonly", "--non-interactive", "--agree-tos", "--register-unsafely-without-email", "--dns-cloudflare", "--dns-cloudflare-credentials", CF_INI, "--dns-cloudflare-propagation-seconds", "30", "--cert-name", domain, "--expand", "-d", domain];
  for (const h of hosts) args.push("-d", h);
  const wc = (loadData().settings || {}).webontCert;
  if (wc && wc.endsWith(".webont." + domain) && !hosts.includes(wc)) args.push("-d", wc);
  const r = await runStream("certbot", args, { timeoutMs: 6 * 60 * 1000 });
  if (r.code !== 0) return { error: "Sertifikat gagal diperluas (lihat log). Let's Encrypt membatasi 5 kali gagal per jam." };
  await httpsEnable(domain);
  return { ok: true };
}
// Perbarui link GenieACS yang dibuat dari subdomain sesuai mode port
async function refreshSubUrls(d) {
  const s = d.settings || {};
  const notes = [];
  for (const [svc, x] of Object.entries(s.subdomains || {})) {
    if (!x || !x.host || !subServices(d)[svc]) continue;
    const want = subUrl(svc, x.host);
    if (svc === "acs") s.genieUrl = want;
    notes.push(want);
  }
  return notes;
}
function stdOnSteps(want) {
  // want: { http, https } port baru (opsional); bawaan dari pengaturan
  const P = want || stdConf(loadData());
  return [
    {
      label: `Periksa port ${P.http} dan ${P.https}`,
      run: async () => {
        const r = await stdPortsProbe(P);
        if (r.error) return { error: r.error + ". Hentikan aplikasi itu (mis. nginx/apache) atau pilih port lain." };
        return { detail: "Port bisa dipakai" };
      },
    },
    {
      label: "Sertifikat untuk subdomain",
      weight: 3,
      run: async () => {
        const d = loadData();
        const cf = d.settings.cloudflare;
        const SV = subServices(d);
        const hosts = Object.entries(d.settings.subdomains || {}).filter(([k, x]) => SV[k] && x && x.host).map(([, x]) => x.host);
        if (!(cf && cf.https && HTTPS_ON) || !hosts.length) return { skip: true, detail: "Tidak diperlukan" };
        const r = await certExpand(cf.domain, hosts);
        if (r.error) return r;
        return { detail: `Sertifikat mencakup ${[cf.domain].concat(hosts).join(", ")}` };
      },
    },
    {
      label: `Aktifkan port ${P.http} dan ${P.https}`,
      run: async () => {
        const old = STD_ON ? Object.assign({}, STD_PORTS) : null;
        if (STD_ON && (STD_PORTS.http !== P.http || STD_PORTS.https !== P.https)) stdPortsStop();
        let r = await stdPortsStart(P);
        if (r.error) {
          if (old) await stdPortsStart(old); // kembali ke port lama
          return r;
        }
        const d = loadData();
        d.settings.stdPorts = true;
        if (P.http === stdDef("http")) delete d.settings.stdHttp; else d.settings.stdHttp = P.http;
        if (P.https === stdDef("https")) delete d.settings.stdHttps; else d.settings.stdHttps = P.https;
        STD_ERR = "";
        const notes = await refreshSubUrls(d);
        saveData(d);
        return { detail: "Panel: " + panelPublicUrl(settings(d), d) + (notes.length ? " · " + notes.join(" · ") : "") };
      },
    },
  ];
}
function stdOffSteps() {
  return [
    {
      label: "Matikan port 80 dan 443",
      run: async () => {
        stdPortsStop();
        const d = loadData();
        d.settings.stdPorts = false;
        const notes = await refreshSubUrls(d);
        saveData(d);
        return { detail: `Panel kembali di port ${PORT}` + (notes.length ? " · " + notes.join(" · ") : "") };
      },
    },
  ];
}

// ---------- Kesehatan VPS ----------
const HEALTH_STATE = path.dirname(DATA_FILE) + "/health-state.json";
let CPU_PREV = null, CPU_PCT = null;
function cpuSample() {
  try {
    const l = fs.readFileSync("/proc/stat", "utf8").split("\n")[0].trim().split(/\s+/).slice(1).map(Number);
    const idle = l[3] + (l[4] || 0), total = l.reduce((a, b) => a + b, 0);
    if (CPU_PREV && total > CPU_PREV.total) CPU_PCT = Math.round((1 - (idle - CPU_PREV.idle) / (total - CPU_PREV.total)) * 1000) / 10;
    CPU_PREV = { idle, total };
  } catch (e) {
    // bukan Linux
  }
}
cpuSample();
setInterval(cpuSample, 30 * 1000).unref();
function healthConf(d) {
  const x = ((d || loadData()).settings || {}).health || {};
  return {
    enabled: x.enabled !== false,
    days: clampInt(x.days, 1, 30, 7),
    time: /^([01]\d|2[0-3]):[0-5]\d$/.test(x.time || "") ? x.time : "08:00",
    alerts: x.alerts !== false,
  };
}
function healthStateLoad() {
  try { return JSON.parse(fs.readFileSync(HEALTH_STATE, "utf8")); } catch (e) { return { lastSent: 0, alerts: {} }; }
}
function healthStateSave(x) {
  try { fs.writeFileSync(HEALTH_STATE, JSON.stringify(x)); } catch (e) { /* abaikan */ }
}
async function unitInfo(unit) {
  const r = await run("systemctl", ["show", "-p", "LoadState", "-p", "ActiveState", "--value", unit], 8000);
  const [load, act] = r.out.trim().split("\n");
  return { loaded: load === "loaded", active: act === "active" };
}
async function vpsHealth(d) {
  d = d || loadData();
  const out = { at: Date.now(), cores: os.cpus().length || 1, load: os.loadavg().map((x) => Math.round(x * 100) / 100), cpu: CPU_PCT, uptime: Math.round(os.uptime() * 1000) };
  try {
    const m = {};
    for (const l of fs.readFileSync("/proc/meminfo", "utf8").split("\n")) { const x = l.match(/^(\w+):\s+(\d+)/); if (x) m[x[1]] = parseInt(x[2], 10) * 1024; }
    out.mem = { total: m.MemTotal || 0, used: (m.MemTotal || 0) - (m.MemAvailable || m.MemFree || 0) };
    out.swap = { total: m.SwapTotal || 0, used: (m.SwapTotal || 0) - (m.SwapFree || 0) };
  } catch (e) {
    out.mem = { total: os.totalmem(), used: os.totalmem() - os.freemem() };
    out.swap = { total: 0, used: 0 };
  }
  out.mem.pct = out.mem.total ? Math.round((out.mem.used / out.mem.total) * 100) : 0;
  out.swap.pct = out.swap.total ? Math.round((out.swap.used / out.swap.total) * 100) : 0;
  const df = await run("df", ["-kP", "/"], 8000);
  const dl = df.out.trim().split("\n")[1];
  if (dl) {
    const c = dl.split(/\s+/);
    out.disk = { mount: c[5] || "/", total: parseInt(c[1], 10) * 1024, used: parseInt(c[2], 10) * 1024 };
    out.disk.pct = out.disk.total ? Math.round((out.disk.used / out.disk.total) * 100) : 0;
  }
  // Layanan: inti panel + yang terpasang
  const units = [["gerbangku", "Panel"], ["xl2tpd", "VPN L2TP"], ...GENIE_UNITS.map(([u, l]) => [u, "GenieACS " + l.replace(/\s*\(.*\)/, "")]), ["mongod", "MongoDB"]];
  // IPsec hanya ditampilkan bila dipakai (libreswan: ipsec, strongSwan: strongswan-starter / strongswan)
  if (d.settings && d.settings.useIpsec) {
    for (const u of ["ipsec", "strongswan-starter", "strongswan"]) {
      if ((await unitInfo(u)).loaded) { units.splice(2, 0, [u, "IPsec"]); break; }
    }
  }
  if (addonInstalled(d, "zerotier")) units.push(["zerotier-one", "ZeroTier"]);
  if (addonInstalled(d, "wireguard")) units.push([`wg-quick@${WG_IFACE}`, "WireGuard"]);
  // Nama layanan tiap aplikasi: NOC Monitor = mikrotik-monitor, ACS-Pro/ACS TR-069 = genieacs-ui, lainnya addon-<id>
  for (const [id, a] of Object.entries(ADDONS)) if (a.kind === "aplikasi" && addonInstalled(d, id)) units.push([a.unit || (a.genie ? "genieacs-ui" : `addon-${id}`), a.name]);
  out.services = [];
  for (const [unit, label] of units) {
    const u = DRY_RUN && unit === "gerbangku" ? { loaded: true, active: true } : await unitInfo(unit);
    if (!u.loaded && (unit === "mongod" || unit.startsWith("genieacs"))) continue; // GenieACS dipasang terpisah
    out.services.push({ unit, label, active: u.active });
  }
  // Router
  const h = loadHistory();
  out.routers = { up: 0, down: 0, pending: 0 };
  for (const x of d.sites) {
    if (!x.installedAt) out.routers.pending++;
    else if (h.sites[x.id] && h.sites[x.id].state === "down") out.routers.down++;
    else out.routers.up++;
  }
  return out;
}
const fmtBytes = (b) => (b >= 1024 ** 3 ? (b / 1024 ** 3).toFixed(1).replace(".", ",") + " GB" : Math.round(b / 1024 ** 2) + " MB");
function healthNext(d, from) {
  const c = healthConf(d);
  const st = healthStateLoad();
  const tz = tzName(d);
  const [hh, mm] = c.time.split(":").map(Number);
  // Laporan berikutnya: tanggal laporan terakhir + N hari pada jam kirim (zona panel).
  // Belum pernah terkirim: jam kirim berikutnya mulai sekarang.
  const at = (base, addDays) => {
    const L = localDate(base, tz);
    const off = L.getTime() - base;
    return Date.UTC(L.getUTCFullYear(), L.getUTCMonth(), L.getUTCDate() + addDays, hh, mm) - off;
  };
  if (st.lastSent && !from) return at(st.lastSent, c.days);
  const now = from || Date.now();
  const t = at(now, 0);
  return t > now ? t : at(now, 1);
}
function healthMsg(d, x, kind) {
  const tz = tzName(d);
  const down = x.services.filter((v) => !v.active);
  const lines = [
    kind === "test" ? "🖥️ <b>LAPORAN KESEHATAN VPS</b> (uji kirim)" : "🖥️ <b>LAPORAN KESEHATAN VPS</b>",
    `${brandOf(d)} · ${fmtClock(x.at, tz, true)}`,
    "",
    `CPU ${x.cpu == null ? "—" : String(x.cpu).replace(".", ",") + "%"} · beban ${x.load[0].toFixed(2).replace(".", ",")} (${x.cores} inti)`,
    `RAM ${fmtBytes(x.mem.used)} / ${fmtBytes(x.mem.total)} (${x.mem.pct}%)${x.mem.pct >= 90 ? " ⚠️" : ""}`,
    x.swap.total ? `Swap ${fmtBytes(x.swap.used)} / ${fmtBytes(x.swap.total)} (${x.swap.pct}%)` : "Swap tidak ada",
    x.disk ? `Disk ${fmtBytes(x.disk.used)} / ${fmtBytes(x.disk.total)} (${x.disk.pct}%)${x.disk.pct >= 90 ? " ⚠️" : ""}` : "Disk —",
    `Uptime ${fmtDur(x.uptime)}`,
    "",
    down.length ? `❌ Layanan mati: ${down.map((v) => v.label).join(", ")}` : `✅ Semua layanan berjalan (${x.services.length})`,
    `Router: ${x.routers.up} tersambung · ${x.routers.down} terputus${x.routers.pending ? ` · ${x.routers.pending} menunggu` : ""}`,
  ];
  const c = healthConf(d);
  if (kind !== "test" && c.enabled) lines.push("", `Laporan berikutnya ${fmtClock(Date.now() + c.days * 86400e3, tz, true).replace(/\d\d[.:]\d\d$/, c.time.replace(":", "."))}`);
  return lines.join("\n");
}
// Dipanggil tiap menit: laporan terjadwal + peringatan disk/RAM/layanan (maks. 1x per 6 jam per masalah)
let HEALTH_BUSY = false;
async function healthTick() {
  if (HEALTH_BUSY) return;
  HEALTH_BUSY = true;
  try {
    const d = loadData();
    const tg = tgConfig(d);
    const c = healthConf(d);
    if (!tg.active || (!c.enabled && !c.alerts)) return;
    const st = healthStateLoad();
    st.alerts = st.alerts || {};
    const now = Date.now();
    let x = null;
    if (c.enabled) {
      if (!st.lastSent) { st.lastSent = 0; st.firstDue = st.firstDue || healthNext(d, now); }
      const due = st.lastSent ? healthNext(d) : st.firstDue;
      if (now >= due) {
        x = await vpsHealth(d);
        tgEnqueue(healthMsg(d, x));
        st.lastSent = now;
        delete st.firstDue;
        logActivity(null, "Laporan kesehatan VPS dikirim", `CPU ${x.cpu == null ? "-" : x.cpu + "%"} · RAM ${x.mem.pct}% · disk ${x.disk ? x.disk.pct + "%" : "-"}`);
      }
    }
    if (c.alerts && (!st.lastCheck || now - st.lastCheck >= 5 * 60e3)) {
      st.lastCheck = now;
      x = x || (await vpsHealth(d));
      const probs = {};
      if (x.disk && x.disk.pct >= 90) probs.disk = `Disk ${x.disk.pct}% (${fmtBytes(x.disk.used)} / ${fmtBytes(x.disk.total)})`;
      if (x.mem.pct >= 90) probs.ram = `RAM ${x.mem.pct}% (${fmtBytes(x.mem.used)} / ${fmtBytes(x.mem.total)})`;
      for (const v of x.services) if (!v.active) probs["svc:" + v.unit] = `Layanan ${v.label} mati (${v.unit})`;
      const fresh = [], again = [], fixed = [];
      for (const [k, t] of Object.entries(probs)) {
        const a = st.alerts[k];
        if (!a) { fresh.push(t); st.alerts[k] = { since: now, last: now }; }
        else if (now - a.last >= 6 * 3600e3) { again.push(t); a.last = now; }
      }
      for (const k of Object.keys(st.alerts)) if (!probs[k]) { fixed.push(k.startsWith("svc:") ? `Layanan ${(x.services.find((v) => "svc:" + v.unit === k) || { label: k.slice(4) }).label} berjalan lagi` : k === "disk" ? "Disk di bawah 90% lagi" : "RAM di bawah 90% lagi"); delete st.alerts[k]; }
      if (fresh.length || again.length) tgEnqueue(`⚠️ <b>PERINGATAN VPS</b>\n${[...fresh, ...again].map((t) => "• " + t).join("\n")}\n${brandOf(d)} · ${fmtClock(now, tzName(d), true)}`);
      if (fixed.length) tgEnqueue(`✅ <b>VPS NORMAL LAGI</b>\n${fixed.map((t) => "• " + t).join("\n")}`);
      if (fresh.length) logActivity(null, "Peringatan VPS", fresh.join(" · "));
    }
    healthStateSave(st);
    tgFlush();
  } catch (e) {
    console.error("Cek kesehatan VPS gagal:", e.message);
  } finally {
    HEALTH_BUSY = false;
  }
}

// ---------- Sesi & keamanan login ----------
// Sesi disimpan ke berkas (hanya hash token) agar tidak logout saat panel di-restart.
// Sesi berakhir bila pengguna diam (tanpa klik/ketik/pindah halaman) melewati batas di Pengaturan → Keamanan.
const SESSION_FILE = path.dirname(DATA_FILE) + "/sessions.json";
const BLOCK_FILE = path.dirname(DATA_FILE) + "/login-block.json";
const IDLE_CHOICES = [15, 30, 60, 240, 720];
const BLOCK_STEPS = [5 * 60e3, 30 * 60e3, 24 * 3600e3]; // blokir bertingkat
const sessions = new Map(); // hash token -> { created, last, seen, ip, ua }
const tokHash = (t) => crypto.createHash("sha256").update(String(t)).digest("hex");
function secConf(d) {
  const x = ((d || loadData()).settings || {}).security || {};
  const idleMin = IDLE_CHOICES.includes(parseInt(x.idleMin, 10)) ? parseInt(x.idleMin, 10) : 60;
  return { idleMin, notifyBlock: x.notifyBlock !== false };
}
let IDLE_MS = secConf().idleMin * 60e3;
let sessSaveTimer = null;
function sessionsSave(now) {
  const write = () => {
    sessSaveTimer = null;
    try {
      const o = {};
      const n = Date.now();
      for (const [k, v] of sessions) if (n - v.last <= IDLE_MS) o[k] = v;
      fs.writeFileSync(SESSION_FILE + ".tmp", JSON.stringify(o), { mode: 0o600 });
      fs.renameSync(SESSION_FILE + ".tmp", SESSION_FILE);
    } catch (e) {
      // abaikan
    }
  };
  if (now) return write();
  if (!sessSaveTimer) sessSaveTimer = setTimeout(write, 30 * 1000);
}
function sessionsLoad() {
  try {
    const o = JSON.parse(fs.readFileSync(SESSION_FILE, "utf8"));
    const n = Date.now();
    for (const [k, v] of Object.entries(o)) {
      if (!/^[a-f0-9]{64}$/.test(k)) continue;
      // format lama: angka waktu kedaluwarsa
      const r = typeof v === "number" ? (v > n ? { created: n, last: n, seen: n, ip: "", ua: "" } : null) : v;
      if (r && n - (r.last || 0) <= IDLE_MS) sessions.set(k, r);
    }
  } catch (e) {
    // belum ada
  }
}
sessionsLoad();
// parent: sesi panel induk (untuk aplikasi di subdomain) — ikut berakhir saat induk logout/kedaluwarsa
function newSession(req, parent) {
  const t = crypto.randomBytes(32).toString("hex");
  const n = Date.now();
  const r = { created: n, last: n, seen: n, ip: clientIp(req), ua: String(req.headers["user-agent"] || "").slice(0, 300) };
  if (parent) r.parent = parent;
  sessions.set(tokHash(t), r);
  sessionsSave(true);
  return t;
}
function getCookie(req, name) {
  const h = req.headers.cookie || "";
  for (const part of h.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return "";
}
// Header X-Idle (detik sejak aktivitas terakhir di browser) dikirim halaman panel dan skrip aktivitas aplikasi.
// Penyegaran otomatis membawa nilai idle yang terus bertambah, jadi tidak memperpanjang sesi.
// passive: permintaan latar belakang aplikasi (polling/XHR) — hanya diperiksa, tidak memperpanjang sesi.
function authed(req, passive) {
  const t = getCookie(req, "gerbangku");
  const k = t && tokHash(t);
  const r = k && sessions.get(k);
  if (!r) return false;
  const n = Date.now();
  const par = r.parent ? sessions.get(r.parent) : null;
  if (r.parent && (!par || n - par.last > IDLE_MS)) {
    sessions.delete(k);
    sessionsSave();
    return false;
  }
  if (!passive) {
    const hdr = req.headers["x-idle"];
    const idle = hdr === undefined ? 0 : Math.max(0, parseInt(hdr, 10) || 0);
    const act = Math.min(n, n - idle * 1000);
    if (act > r.last) r.last = act;
    if (par && act > par.last) par.last = act;
  }
  if (n - r.last > IDLE_MS) {
    sessions.delete(k);
    sessionsSave();
    return false;
  }
  r.seen = n;
  r.ip = clientIp(req) || r.ip;
  req.sessKey = k;
  sessionsSave();
  return true;
}
// Ringkas user-agent: "Chrome · Windows"
function uaLabel(ua) {
  ua = String(ua || "");
  const b = /Edg\//.test(ua) ? "Edge" : /OPR\/|Opera/.test(ua) ? "Opera" : /SamsungBrowser/.test(ua) ? "Samsung Internet" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : /curl\//.test(ua) ? "curl" : "Browser";
  const o = /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iPhone/iPad" : /Windows/.test(ua) ? "Windows" : /Mac OS X/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return o ? `${b} · ${o}` : b;
}
function sessionList(req) {
  const n = Date.now();
  const out = [];
  for (const [k, r] of sessions) {
    if (n - r.last > IDLE_MS || r.parent) continue;
    out.push({ id: k.slice(0, 16), device: uaLabel(r.ua), mobile: /Android|iPhone|iPad|Mobile/.test(r.ua || ""), ip: r.ip || "", created: r.created || null, last: r.last, seen: r.seen || r.last, current: k === req.sessKey });
  }
  return out.sort((a, b) => b.current - a.current || b.seen - a.seen);
}
function sessionsDrop(keep, idPrefix) {
  let n = 0;
  for (const [k, r] of [...sessions.entries()]) {
    if (k === keep || (keep && r.parent === keep)) continue;
    if (idPrefix && !k.startsWith(idPrefix)) continue;
    sessions.delete(k);
    n++;
  }
  sessionsSave(true);
  return n;
}
// Blokir salah password bertingkat, disimpan ke berkas agar tetap berlaku setelah restart
const loginFails = new Map(); // ip -> { n, level, until, last }
try {
  const o = JSON.parse(fs.readFileSync(BLOCK_FILE, "utf8"));
  for (const [ip, v] of Object.entries(o)) if (v && typeof v === "object") loginFails.set(ip, v);
} catch (e) {
  // belum ada
}
function blockSave() {
  try {
    const o = {};
    const n = Date.now();
    for (const [ip, v] of loginFails) if (v.until > n || n - (v.last || 0) < 24 * 3600e3) o[ip] = v;
    fs.writeFileSync(BLOCK_FILE + ".tmp", JSON.stringify(o), { mode: 0o600 });
    fs.renameSync(BLOCK_FILE + ".tmp", BLOCK_FILE);
  } catch (e) {
    // abaikan
  }
}
function blockList() {
  const n = Date.now();
  return [...loginFails.entries()].filter(([, v]) => v.until > n).map(([ip, v]) => ({ ip, until: v.until, level: v.level || 1, total: v.total || 0 })).sort((a, b) => b.until - a.until);
}
function clientIp(req) {
  let ip = req.socket.remoteAddress || "";
  if (req.socket.encrypted && PROXY_IPS.has(req.socket.remotePort)) ip = PROXY_IPS.get(req.socket.remotePort);
  return ip.replace(/^::ffff:/, "");
}
function cookieFlags(req) {
  return "HttpOnly; SameSite=Strict; Path=/" + (req.socket.encrypted ? "; Secure" : "");
}

// ---------- HTTP ----------
function send(res, code, obj, headers) {
  const body = typeof obj === "string" ? obj : JSON.stringify(obj);
  res.writeHead(code, Object.assign({
    "Content-Type": typeof obj === "string" ? "text/plain; charset=utf-8" : "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
  }, headers || {}));
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > 64 * 1024) {
        reject(new Error("too large"));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => {
      try {
        const t = Buffer.concat(chunks).toString("utf8");
        resolve(t ? JSON.parse(t) : {});
      } catch (e) {
        reject(e);
      }
    });
    req.on("error", reject);
  });
}

let INDEX_HTML = "";
function indexHtml() {
  if (!INDEX_HTML || process.env.GERBANGKU_DEV === "1")
    INDEX_HTML = fs.readFileSync(path.join(APP_DIR, "public", "index.html"), "utf8");
  return INDEX_HTML;
}

async function handleApi(req, res, url) {
  const method = req.method;
  const p = url.pathname;

  if (method !== "GET" && !(req.headers["content-type"] || "").includes("application/json"))
    return send(res, 415, { error: "Content-Type harus application/json" });
  let body = {};
  if (method !== "GET") {
    try {
      body = await readBody(req);
    } catch (e) {
      return send(res, 400, { error: "Data yang dikirim tidak valid." });
    }
  }

  // --- Data realtime (SSE). Tidak dihitung sebagai aktivitas, jadi logout otomatis tetap berlaku ---
  if (p === "/api/events" && method === "GET") {
    const k = tokHash(getCookie(req, "gerbangku") || "-");
    const alive = () => {
      const r = sessions.get(k);
      return !!r && Date.now() - r.last <= IDLE_MS;
    };
    if (!alive()) return send(res, 401, { error: "Silakan login dulu." });
    res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache, no-transform", Connection: "keep-alive", "X-Accel-Buffering": "no" });
    res.write("retry: 5000\n\n");
    const c = { res };
    SSE.add(c);
    const hb = setInterval(() => {
      if (!alive()) {
        res.write("event: logout\ndata: {}\n\n");
        return res.end();
      }
      res.write(": hb\n\n");
    }, 25000);
    req.on("close", () => {
      clearInterval(hb);
      SSE.delete(c);
    });
    return;
  }
  // --- Login ---
  if (p === "/api/login" && method === "POST") {
    const ip = clientIp(req);
    const now = Date.now();
    const f = loginFails.get(ip) || { n: 0, level: 0, until: 0, last: 0, total: 0 };
    if (f.until > now) {
      const sec = Math.ceil((f.until - now) / 1000);
      return send(res, 429, { error: `Terlalu banyak percobaan. Coba lagi dalam ${sec >= 3600 ? Math.ceil(sec / 3600) + " jam" : sec >= 60 ? Math.ceil(sec / 60) + " menit" : sec + " detik"}.` });
    }
    // Tingkat blokir turun lagi bila 24 jam tanpa percobaan salah
    if (f.last && now - f.last > 24 * 3600e3) { f.level = 0; f.n = 0; }
    const d = loadData();
    if (!checkPassword(body.password || "", d.admin)) {
      f.n += 1;
      f.total = (f.total || 0) + 1;
      f.last = now;
      if (f.n >= 5) {
        const dur = BLOCK_STEPS[Math.min(f.level || 0, BLOCK_STEPS.length - 1)];
        f.level = Math.min((f.level || 0) + 1, BLOCK_STEPS.length);
        f.until = now + dur;
        f.n = 0;
        const lama = fmtDur(dur);
        logActivity(req, "Login diblokir", `${ip} · 5 kali salah password, diblokir ${lama} (tingkat ${f.level})`);
        if (secConf(d).notifyBlock && tgConfig(d).active) {
          tgEnqueue(`🛡️ <b>LOGIN PANEL DIBLOKIR</b>\nIP <code>${ip}</code> salah password 5 kali.\nDiblokir ${lama} (tingkat ${f.level} dari 3) · total ${f.total} percobaan salah.\n${brandOf(d)} · ${fmtClock(now, tzName(d), true)}`);
          tgFlush();
        }
      } else logActivity(req, "Login gagal", "Password salah");
      loginFails.set(ip, f);
      blockSave();
      await new Promise((r) => setTimeout(r, 800));
      return send(res, 401, { error: "Password salah." });
    }
    if (loginFails.has(ip)) {
      // Login berhasil: hitungan salah direset, tingkat blokir tetap diingat 24 jam
      f.n = 0;
      loginFails.set(ip, f);
      blockSave();
    }
    const t = newSession(req);
    logActivity(req, "Login berhasil", uaLabel(req.headers["user-agent"]));
    tgEvent(d, "login", `🔑 <b>LOGIN PANEL</b>\n${escHtml(uaLabel(req.headers["user-agent"]))} dari IP <code>${escHtml(clientIp(req))}</code>`);
    return send(res, 200, { ok: true }, { "Set-Cookie": `gerbangku=${t}; ${cookieFlags(req)}; Max-Age=${30 * 86400}` });
  }
  // Dari panel utama ke aplikasi di subdomain: tiket sekali pakai, lalu aplikasi membuat sesinya sendiri
  if (p === "/api/app-ticket" && method === "GET") {
    if (!authed(req)) return send(res, 401, { error: "Sesi berakhir. Silakan login lagi." });
    let to;
    try { to = new URL(String(url.searchParams.get("to") || "")); } catch (e) { return send(res, 400, "Alamat tidak valid"); }
    const h = to.hostname.toLowerCase();
    if (!/^https?:$/.test(to.protocol) || !proxyHostApp(h)) return send(res, 400, "Alamat bukan aplikasi panel ini");
    const nx = to.pathname + to.search;
    res.writeHead(302, { Location: `${to.protocol}//${to.host}/__gerbangku/masuk?t=${appTicket(h, req.sessKey)}&next=${encodeURIComponent(nx)}`, "Cache-Control": "no-store" });
    return res.end();
  }
  if (p === "/api/logout" && method === "POST") {
    if (authed(req)) logActivity(req, "Logout", "");
    sessions.delete(tokHash(getCookie(req, "gerbangku")));
    sessionsSave(true);
    return send(res, 200, { ok: true }, { "Set-Cookie": `gerbangku=; ${cookieFlags(req)}; Max-Age=0` });
  }
  if (p === "/api/me" && method === "GET") {
    const d = loadData();
    // Belum ada password admin (baru dipasang): panel membuka wizard pemasangan awal
    const setup = !d.admin;
    const out = { loggedIn: authed(req), panelName: brandOf(d), setup, lang: (d.settings && d.settings.lang) || "" };
    if (setup) out.defaults = { tunnelNet: tun(d).net, timezone: (d.settings && d.settings.timezone) || "Asia/Jakarta", timezones: Object.entries(TIMEZONES).map(([id, v]) => ({ id, label: v.label })), panelName: brandOf(d) };
    return send(res, 200, out);
  }
  // --- Wizard pemasangan awal: password admin dibuat sendiri saat panel pertama dibuka ---
  // Sesi sementara dipakai wizard untuk menyimpan pengaturan, lalu wizard logout
  // supaya pengguna masuk lagi dengan password yang baru dibuat.
  if (p === "/api/setup" && method === "POST") {
    const d = loadData();
    if (d.admin) return send(res, 409, { error: "Panel sudah dipasang. Silakan login." });
    const pw = String(body.password || "");
    if (pw.length < 8) return send(res, 400, { error: "Password minimal 8 karakter." });
    d.admin = hashPassword(pw);
    delete d.setupCode;
    saveData(d);
    logActivity(req, "Pemasangan awal", "Password admin dibuat lewat wizard");
    const t = newSession(req);
    return send(res, 200, { ok: true }, { "Set-Cookie": `gerbangku=${t}; ${cookieFlags(req)}; Max-Age=${30 * 86400}` });
  }
  // Tanda aktivitas dari browser (klik/ketik) dan sisa waktu sesi
  if (p === "/api/session" && (method === "GET" || method === "POST")) {
    if (!authed(req)) return send(res, 401, { error: "Sesi berakhir. Silakan login lagi." });
    const r = sessions.get(req.sessKey);
    return send(res, 200, { idleMs: IDLE_MS, remainMs: Math.max(0, IDLE_MS - (Date.now() - r.last)) });
  }
  // Jalur data untuk aplikasi (hanya dari dalam VPS, wajib kunci aplikasi)
  if (p.startsWith("/api/addon/")) {
    const ip = (req.socket.remoteAddress || "").replace(/^::ffff:/, "");
    const d = loadData();
    const key = String(req.headers["x-addon-key"] || "");
    const ok = (ip === "127.0.0.1" || ip === "::1") && d.settings && d.settings.addonKey && key.length === d.settings.addonKey.length && crypto.timingSafeEqual(Buffer.from(key), Buffer.from(d.settings.addonKey));
    if (!ok) return send(res, 403, { error: "Akses ditolak" });
    // Panel ACS: buka web ONT lewat pintu web ONT panel
    if (p === "/api/addon/ont-open" && method === "POST") {
      const r = await gwOpen(d, { ip: body.ip, tport: body.port, label: body.label, host: String(body.host || "").replace(/:\d+$/, ""), by: "Panel ACS" });
      return send(res, r.error ? 400 : 200, r);
    }
    if (p === "/api/addon/routers" && method === "GET") {
      const st = settings(d);
      const links = await siteLinks(d);
      const h = loadHistory();
      const now = Date.now();
      return send(res, 200, {
        panel: { name: st.brand, version: VERSION, url: panelPublicUrl(st, d), tunnelLocal: st.tun.local, ztVpsIp: st.zt ? st.zt.vpsIp : "" },
        routers: d.sites.map((x) => {
          const v = siteView(x, st, links, h, now);
          return {
            id: x.id,
            name: x.name,
            note: x.note || "",
            transport: trOf(x),
            address: isZt(x) ? x.ztIp || "" : isWg(x) ? x.wgIp || "" : x.tunnelIp,
            vpsAddress: isZt(x) ? (st.zt ? st.zt.vpsIp : "") : isWg(x) ? (st.wg ? st.wg.vpsIp : "") : st.tun.local,
            realSubnet: x.realSubnet,
            virtualSubnet: x.virtualSubnet,
            state: v.state,
            online: v.state === "up",
            downSince: v.downSince,
            uptime: v.uptime || null,
            panelLink: `#/router/${x.id}`,
          };
        }),
      });
    }
    return send(res, 404, { error: "Tidak ditemukan." });
  }
  // Dipanggil script MikroTik (tanpa login): router ZeroTier melapor Node ID-nya memakai kunci per router
  if (p === "/api/zt/join" && method === "GET") {
    const k = String(url.searchParams.get("k") || "");
    const n = String(url.searchParams.get("n") || "").trim().toLowerCase();
    if (!/^[0-9a-f]{24}$/.test(k) || !/^[0-9a-f]{10}$/.test(n)) return send(res, 400, "Permintaan tidak valid");
    const d = loadData();
    const site = d.sites.find((x) => isZt(x) && x.joinKey && x.joinKey.length === k.length && crypto.timingSafeEqual(Buffer.from(x.joinKey), Buffer.from(k)));
    if (!site) return send(res, 404, "Router tidak ditemukan");
    if (site.ztNode === n && site.ztIp) return send(res, 200, `OK ${site.ztIp}`);
    const before = site.ztNode;
    const r = await ztBind(d, site, n);
    if (r.error) {
      logActivity(req, "Router ZeroTier gagal terdaftar otomatis", `${site.name} · node ${n} · ${r.error}`);
      return send(res, 409, r.error);
    }
    saveData(d);
    logActivity(req, "Router ZeroTier terdaftar otomatis", `${site.name} · node ${n}${before && before !== n ? ` (sebelumnya ${before})` : ""} · IP ${site.ztIp}`);
    await applyFirewall(d);
    ztPingAll(d).catch(() => {});
    return send(res, 200, `OK ${site.ztIp}`);
  }

  // --- Rentang IP virtual: daftar pilihan beserta hasil pemeriksaan bentrok ---
  // Boleh tanpa login selama wizard pemasangan awal (belum ada password admin)
  if (p === "/api/virtual" && method === "GET" && (authed(req) || !loadData().admin)) {
    const d = loadData();
    const V = vcfg(d);
    const size = VIRTUAL_SIZES[url.searchParams.get("size")] ? parseInt(url.searchParams.get("size"), 10) : V.size;
    const nets = await vpsNets();
    const res1 = (base, sz) => {
      const c = vCheck(d, base, sz, nets);
      return c.error ? { ok: false, error: c.error } : { ok: true, range: c.range.text, block: c.block.text, vpn: c.vpn.text, warns: c.warns };
    };
    const choices = VIRTUAL_CHOICES.map((b) => Object.assign({ base: b, cls: vClass(parseCidr(b + "/32")) }, res1(b, size)));
    const out = { cur: vView(d), size, sizes: Object.keys(VIRTUAL_SIZES).map(Number), choices, nets: nets.map((x) => ({ net: x.text, dev: x.dev })), vpn: tun(d).net };
    const base = url.searchParams.get("base");
    if (base) out.check = Object.assign({ base }, res1(base, size));
    return send(res, 200, out);
  }

  if (!authed(req)) return send(res, 401, { error: "Silakan login dulu." });

  if (p === "/api/virtual/free" && method === "GET") {
    const d = loadData();
    const pre = parseInt(url.searchParams.get("prefix"), 10);
    if (!(pre >= 16 && pre <= 29)) return send(res, 400, { error: "Ukuran LAN /16 sampai /29." });
    const except = String(url.searchParams.get("except") || "");
    const V = vcfg(d);
    if (pre < V.range.prefix) return send(res, 200, { range: V.text, list: [], note: `LAN /${pre} lebih besar dari rentang IP virtual ${V.text}.` });
    // Subnet yang sudah dipakai router lain ikut dikirim agar bisa ditandai di pilihan
    const sz = Math.pow(2, 32 - pre);
    const end = vLimit(V);
    const others = d.sites.filter((s) => s.id !== except).map((s) => ({ c: parseCidr(s.virtualSubnet), name: s.name })).filter((x) => x.c);
    const used = [];
    for (let net = V.range.net, n = 0; net + sz <= end && n < 512; net += sz, n++) {
      const hit = others.find((o) => overlap(o.c, { net, size: sz }));
      if (hit) used.push({ subnet: intToIp(net) + "/" + pre, by: hit.name });
    }
    return send(res, 200, { range: V.text, list: vFreeList(d, pre, { except, max: 256 }), used });
  }
  if (p === "/api/virtual" && method === "PUT") {
    const d = loadData();
    const r = await setVirtual(d, body);
    if (r.error) return send(res, 400, { error: r.error });
    if (!r.changed) return send(res, 200, { ok: true, changed: false });
    saveData(d);
    logActivity(req, "Rentang IP virtual diganti", `${r.from} → ${r.to} · jaringan VPN ${r.vpnTo}${r.stale ? ` · ${r.stale} router perlu pasang ulang script` : ""}`);
    if (r.tunnelChanged) syncXl2tpd(d);
    await applyAll(d, r.removed);
    if (r.tunnelChanged) await restartXl2tpd();
    return send(res, 200, { ok: true, changed: true, stale: d.sites.filter((x) => x.netStale).length, warns: r.warns, vpn: r.vpnTo });
  }

  // --- Alamat VPS: IP otomatis, atau domain custom yang sudah mengarah ke VPS ini ---
  if (p === "/api/vps-address" && method === "POST") {
    const d = loadData();
    d.settings = d.settings || {};
    if (d.settings.cloudflare) return send(res, 400, { error: "Alamat VPS sedang diatur lewat Domain & HTTPS (Cloudflare)." });
    const before = d.settings.publicIp || "";
    if (body.detect) {
      if (before && ipToInt(before) === null) return send(res, 400, { error: "Alamat VPS memakai domain." });
      const ip = await realPublicIp(true);
      if (!ip) return send(res, 400, { error: "IP publik VPS tidak terdeteksi. Pastikan VPS terhubung ke internet." });
      d.settings.publicIp = ip;
      saveData(d);
      if (ip !== before) logActivity(req, "Alamat VPS diubah", `${before || "(otomatis)"} → ${ip}`);
      return send(res, 200, { ok: true, publicIp: ip, changed: ip !== before });
    }
    const dom = String(body.domain || "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/[/:].*$/, "");
    if (!isHostname(dom)) return send(res, 400, { error: "Domain tidak valid. Contoh: vpn.domainanda.com" });
    const c = await vpsDomainCheck(dom);
    if (!c.ok) return send(res, 400, { error: `Gagal: ${c.error}. Ubah record A domain ke ${c.ip || "IP VPS ini"}, tunggu beberapa menit, lalu coba lagi.` });
    d.settings.publicIp = dom;
    saveData(d);
    VPS_DOM = c;
    logActivity(req, "Alamat VPS diubah", `${before || "(otomatis)"} → ${dom}`);
    return send(res, 200, { ok: true, publicIp: dom, ip: c.ip });
  }
  // --- Pintu web ONT ---
  if (p === "/api/ontgw" && method === "GET") {
    const d = loadData();
    const c = gwCfg(d);
    const m = await gwDomainMode(d).catch(() => ({ mode: "ip", note: "" }));
    return send(res, 200, { cfg: c, list: gwList(), publicIp: settings(d).publicIp || "", idleMin: GW_IDLE_MS / 60000, mode: m });
  }
  if (p === "/api/ontgw/open" && method === "POST") {
    const r = await gwOpen(loadData(), { ip: body.ip, tport: body.port, label: body.label, host: reqHost(req), sess: req.sessKey, by: "panel" });
    return send(res, r.error ? 400 : 200, r);
  }
  if (p === "/api/ontgw/close" && method === "POST") {
    const id = /^\d+$/.test(String(body.id || body.port || "")) ? parseInt(body.id || body.port, 10) : String(body.id || "");
    const s = GW_SLOTS.get(id);
    if (!s) return send(res, 404, { error: "Web ONT ini sudah tertutup." });
    gwClose(id);
    logActivity(req, "Web ONT ditutup", `${s.label || s.ip} (${s.ip}) · ${s.host || "port " + s.port}`);
    return send(res, 200, { ok: true });
  }
  // Daftar ONT (untuk tombol Buka web ONT)
  if (p === "/api/genie/devices" && method === "GET") {
    const d = loadData();
    const dev = await genieDevices();
    if (dev.error) return send(res, 200, { error: dev.error, devices: [] });
    const subs = d.sites.map((s) => [parseCidr(s.virtualSubnet), s]);
    const links = await siteLinks(d);
    const dec = (x) => { try { return decodeURIComponent(x); } catch (e) { return x; } };
    return send(res, 200, {
      devices: dev.devices.map((x) => {
        const parts = String(x.id).split("-");
        const hit = x.ip ? subs.find(([c]) => c && inSubnet(x.ip, c)) : null;
        const site = hit ? hit[1] : null;
        return { id: x.id, serial: x.sn || dec(parts[parts.length - 1] || x.id), product: x.pc || (parts.length >= 3 ? dec(parts.slice(1, -1).join("-")) : ""), oui: x.oui || (parts.length >= 2 ? parts[0] : ""), ip: x.ip || "", last: x.last, site: site ? site.name : "", siteId: site ? site.id : "", siteOnline: site ? !!links[site.id] : false };
      }),
    });
  }
  // --- Akun GenieACS UI ---
  if (p === "/api/genie/users" && method === "GET") return send(res, 200, await genieUsers());
  if (p === "/api/genie/users" && method === "POST") {
    const u = String(body.username || "").trim();
    if (!/^[A-Za-z0-9._@-]{2,40}$/.test(u)) return send(res, 400, { error: "Username 2-40 karakter: huruf, angka, titik, minus, garis bawah, atau @." });
    let pw = String(body.password || "");
    const reset = body.action === "reset";
    if (reset) pw = randomPassword(12);
    else if (pw.length < 8) return send(res, 400, { error: "Password minimal 8 karakter." });
    const r = await genieSetPassword(u, pw, body.action === "create");
    if (r.error) return send(res, 400, { error: r.error });
    logActivity(req, body.action === "create" ? "Akun GenieACS dibuat" : reset ? "Password GenieACS direset" : "Password GenieACS diganti", u);
    return send(res, 200, { ok: true, password: reset ? pw : undefined });
  }
  // --- Ringkasan ---
  if (p === "/api/overview" && method === "GET") {
    const d = loadData();
    const st = settings(d);
    const links = await siteLinks(d);
    await refreshPublicIps(d).catch(() => {});
    const h = loadHistory();
    const now = Date.now();
    const tg = tgConfig(d);
    const cf = (d.settings && d.settings.cloudflare) || null;
    const tz = tzName(d);
    return send(res, 200, {
      settings: {
        publicIp: st.publicIp,
        vpsRealIp: REAL_IP.ip,
        vpsDomain: VPS_DOM && VPS_DOM.domain === st.publicIp ? { ok: VPS_DOM.ok, error: VPS_DOM.error, ips: VPS_DOM.ips } : null,
        pskSet: !!st.psk,
        psk: st.psk,
        useIpsec: st.useIpsec,
        interSite: !(d.settings && d.settings.interSite === false),
        genie: genieOn(),
        genieCidr: st.genieCidr,
        virtualPool: vcfg(d).text,
        virtual: vView(d),
        acsUrl: acsUrlOf(st),
        genieUrl: genieUrl(d, st.publicIp),
        genieUrlManual: (d.settings && d.settings.genieUrl) || "",
        zt: st.zt ? { nwid: st.zt.nwid, name: st.zt.name, subnet: st.zt.subnet, vpsIp: st.zt.vpsIp, iface: st.zt.iface, checkError: st.zt.checkError || "" } : null,
        wg: st.wg ? { subnet: st.wg.subnet, vpsIp: st.wg.vpsIp, port: st.wg.port, pub: st.wg.pub, up: WG_UP } : null,
        tunnelNet: st.tun.net,
        tunnelLocal: st.tun.local,
        tunnelStatic: `${intToIp(st.tun.first)} - ${intToIp(st.tun.last)}`,
        tunnelPool: `${st.tun.poolStart} - ${st.tun.poolEnd}`,
        tunnelDev: `${intToIp(st.tun.devFirst)} - ${intToIp(st.tun.devLast)}`,
        tunnelMax: st.tun.last - st.tun.first + 1,
        presets: SERVICE_PRESETS,
        autoPortStart: FWD_AUTO_START,
        reservedPorts: Array.from(RESERVED_PORTS),
        port: PORT,
        stdPorts: { enabled: stdWanted(d), active: STD_ON, error: STD_ERR, http: STD_ON ? STD_PORTS.http : stdConf(d).http, https: STD_ON ? STD_PORTS.https : stdConf(d).https, defHttp: stdDef("http"), defHttps: stdDef("https") },
        panelUrl: panelPublicUrl(st, d),
        addons: Object.assign(Object.fromEntries(Object.entries(ADDONS).map(([id, a]) => [id, { installed: addonInstalled(d, id), kind: a.kind, name: a.name, icon: a.icon, color: a.color || "blue", tagline: a.tagline || "", path: a.kind === "aplikasi" ? addonPath(d, id) : "", url: a.kind === "aplikasi" ? addonUrl(d, id) : "" }])), { wireguard: { installed: addonInstalled(d, "wireguard"), kind: "inti", name: "WireGuard" } }),
        version: VERSION,
        updates: updateSummary(),
        panelName: st.brand,
        lang: d.settings.lang || "",
        brandHistory: st.brands.filter((n) => n !== st.brand),
        timezone: tz,
        timezones: Object.entries(TIMEZONES).map(([id, v]) => ({ id, label: v.label })),
        telegram: {
          enabled: tg.enabled,
          active: tg.active,
          tokenSet: !!tg.token,
          tokenMask: tg.token ? tg.token.split(":")[0] + ":••••" + tg.token.slice(-4) : "",
          botName: tg.botName,
          chatId: tg.chatId,
          chatTitle: tg.chatTitle,
          threadId: tg.threadId,
          threadName: tg.threadName,
          delayMin: tg.delayMin,
          notifyRecovery: tg.notifyRecovery,
          remindMin: tg.remindMin,
          quietStart: tg.quietStart,
          quietEnd: tg.quietEnd,
          events: tg.events,
          eventList: TG_EVENTS,
          lastOk: TG_STATUS.lastOk,
          lastError: TG_STATUS.lastError,
          lastErrorAt: TG_STATUS.lastErrorAt,
        },
        cloudflare: cf
          ? { domain: cf.domain, zoneName: cf.zoneName, ip: cf.ip, https: !!cf.https, subdomains: d.settings.subdomains || {}, subServices: Object.entries(subServices(d)).map(([k, x]) => ({ key: k, label: x.label, def: x.def, port: x.stdOnly ? 0 : x.port(), addon: !!x.addon })), stdActive: STD_ON, httpsActive: HTTPS_ON, appliedAt: cf.appliedAt, certExpiry: cf.https ? certExpiry(cf.domain) : null, publicIpBefore: d.settings.publicIpBeforeCf || "" }
          : null,
      },
      sites: d.sites.map((s) => {
        const v = siteView(s, st, links, h, now);
        // Ringkasan uptime untuk dashboard
        const hs = siteHistory(s, h, now, tz);
        if (!hs.pending) {
          v.uptime = hs.uptime;
          v.days = hs.days.map((x) => x.status);
          v.incidents30 = hs.events.filter((e) => e.s >= now - 30 * DAY_MS).length;
        }
        return v;
      }),
    });
  }

  // --- Log aktivitas ---
  if (p === "/api/activity" && method === "GET") {
    const q = String(url.searchParams.get("q") || "").trim().toLowerCase();
    let a = readJson(ACTIVITY_FILE, []);
    if (!Array.isArray(a)) a = [];
    a = a.slice().reverse();
    if (q) a = a.filter((x) => [x.a, x.d, x.ip].join(" ").toLowerCase().includes(q));
    return send(res, 200, { total: a.length, items: a.slice(0, 300), tz: TIMEZONES[tzName(loadData())].label });
  }

  // --- Telegram ---
  if (p.startsWith("/api/telegram/") && method === "POST") {
    const d = loadData();
    const saved = tgConfig(d);
    const token = String(body.token || "").trim() || saved.token;
    if (!token) return send(res, 400, { error: "Isi token bot dulu." });
    if (!/^\d{5,}:[A-Za-z0-9_-]{30,}$/.test(token)) return send(res, 400, { error: "Format token salah. Contoh: 123456789:AAH…  (salin dari @BotFather)" });
    if (p === "/api/telegram/detect") {
      const r = await tgDetect(token);
      if (r.error) return send(res, 400, { error: r.error, webhook: !!r.webhook });
      return send(res, 200, r);
    }
    if (p === "/api/telegram/webhook") {
      const r = await tgCall(token, "getWebhookInfo", {});
      if (!(r.json && r.json.ok)) return send(res, 400, { error: tgErr(r) });
      const w = r.json.result || {};
      return send(res, 200, { url: w.url || "", pending: w.pending_update_count || 0, lastError: w.last_error_message || "" });
    }
    if (p === "/api/telegram/delete-webhook") {
      const info = await tgCall(token, "getWebhookInfo", {});
      const oldUrl = (info.json && info.json.ok && info.json.result && info.json.result.url) || "";
      const r = await tgCall(token, "deleteWebhook", { drop_pending_updates: false });
      if (!(r.json && r.json.ok)) return send(res, 400, { error: tgErr(r) });
      logActivity(req, "Webhook bot Telegram dihapus", oldUrl ? `Sebelumnya: ${oldUrl.replace(/(bot)?\d{5,}:[A-Za-z0-9_-]{30,}/g, "•••")}` : "Tidak ada webhook aktif");
      return send(res, 200, { ok: true, oldUrl });
    }
    if (p === "/api/telegram/test") {
      const chatId = String(body.chatId || saved.chatId || "").trim();
      if (!chatId) return send(res, 400, { error: "Pilih grup dulu (klik Deteksi grup & topik)." });
      const c = { token, chatId, threadId: parseInt(body.threadId, 10) || 0 };
      const tz = tzName(d);
      const r = await tgSend(c, `✅ <b>Tes notifikasi</b>\n${escHtml(brandOf(d))} terhubung. Notifikasi VPN terputus akan dikirim ke sini.\n<i>${fmtClock(Date.now(), tz, true)} ${TIMEZONES[tz].label}</i>`, false);
      if (!r.ok) return send(res, 400, { error: r.error });
      logActivity(req, "Tes notifikasi Telegram", body.chatTitle || chatId);
      return send(res, 200, { ok: true });
    }
  }
  if (p === "/api/telegram" && method === "PUT") {
    const d = loadData();
    d.settings = d.settings || {};
    const old = d.settings.telegram || {};
    const t = Object.assign({}, old);
    if (body.clear) {
      delete d.settings.telegram;
      saveData(d);
      tgQueue.length = 0;
      logActivity(req, "Telegram dihapus", "Token dan grup dihapus dari panel");
      return send(res, 200, { ok: true });
    }
    const token = String(body.token || "").trim();
    if (token) {
      if (!/^\d{5,}:[A-Za-z0-9_-]{30,}$/.test(token)) return send(res, 400, { error: "Format token salah. Contoh: 123456789:AAH…  (salin dari @BotFather)" });
      t.token = token;
    }
    if (body.botName !== undefined) t.botName = String(body.botName || "").slice(0, 64);
    if (body.chatId !== undefined) {
      const cid = String(body.chatId || "").trim();
      if (cid && !/^-?\d+$/.test(cid)) return send(res, 400, { error: "ID grup tidak valid." });
      t.chatId = cid;
      t.chatTitle = String(body.chatTitle || "").slice(0, 128);
      t.threadId = parseInt(body.threadId, 10) || 0;
      t.threadName = t.threadId ? String(body.threadName || "").slice(0, 128) : "";
    }
    const hm = (v) => v === "" || /^([01]\d|2[0-3]):[0-5]\d$/.test(v);
    const qs = String(body.quietStart || "");
    const qe = String(body.quietEnd || "");
    if (!hm(qs) || !hm(qe)) return send(res, 400, { error: "Jam tenang harus berformat JJ:MM, contoh 23:00." });
    if (!!qs !== !!qe) return send(res, 400, { error: "Isi jam mulai dan jam selesai jam tenang, atau kosongkan keduanya." });
    const delay = parseInt(body.delayMin, 10);
    if (!(delay >= 1 && delay <= 1440)) return send(res, 400, { error: "Jeda sebelum lapor harus 1–1440 menit." });
    const remind = parseInt(body.remindMin, 10);
    if (!(remind === 0 || (remind >= 10 && remind <= 1440))) return send(res, 400, { error: "Pengingat harus 0 (mati) atau 10–1440 menit." });
    t.enabled = body.enabled !== false;
    t.delayMin = delay;
    t.remindMin = remind;
    t.notifyRecovery = body.notifyRecovery !== false;
    t.quietStart = qs;
    t.quietEnd = qe;
    if (body.events && typeof body.events === "object") {
      t.events = {};
      for (const [k] of TG_EVENTS) t.events[k] = !!body.events[k];
    }
    if (t.enabled && !t.token) return send(res, 400, { error: "Isi token bot dulu." });
    if (t.enabled && !t.chatId) return send(res, 400, { error: "Pilih grup tujuan dulu (klik Deteksi grup & topik)." });
    if (body.timezone !== undefined && TIMEZONES[body.timezone]) d.settings.timezone = body.timezone;
    d.settings.telegram = t;
    saveData(d);
    logActivity(req, "Pengaturan Telegram disimpan", `${t.enabled ? "Aktif" : "Nonaktif"} · ${t.chatTitle || t.chatId || "-"}${t.threadName ? " / " + t.threadName : ""} · jeda ${t.delayMin} menit`);
    return send(res, 200, { ok: true });
  }

  // --- Cloudflare ---
  if (p === "/api/cloudflare/start" && method === "POST") {
    const d = loadData();
    const saved = (d.settings && d.settings.cloudflare) || {};
    const domain = String(body.domain || "").trim().toLowerCase().replace(/\.$/, "");
    if (!isHostname(domain)) return send(res, 400, { error: "Domain tidak valid. Contoh: vpn.domainanda.com" });
    const token = String(body.token || "").trim() || saved.token || "";
    if (!token) return send(res, 400, { error: "Isi API token Cloudflare." });
    if (!/^[A-Za-z0-9_-]{20,}$/.test(token)) return send(res, 400, { error: "Format token tidak valid. Pakai API Token (bukan Global API Key)." });
    if (CF_JOB && !CF_JOB.done) await (CF_JOB.kind === "sub" ? cfRollbackSub(CF_JOB) : cfRollback(CF_JOB));
    CF_JOB = { id: crypto.randomBytes(8).toString("hex"), domain, token, https: body.https !== false, tz: tzName(d), steps: cfSteps(body.https !== false), idx: 0, ctx: {}, created: Date.now(), done: false };
    return send(res, 200, { jobId: CF_JOB.id, steps: CF_JOB.steps });
  }
  if (p === "/api/cloudflare/subs" && method === "POST") {
    const d = loadData();
    const cf = d.settings && d.settings.cloudflare;
    if (!cf || !cf.token || !cf.zoneId) return send(res, 400, { error: "Hubungkan domain Cloudflare dulu." });
    const subs = {};
    const SUB_SERVICES = subServices(d);
    for (const svc of Object.keys(SUB_SERVICES)) {
      const label = String((body[svc] === undefined ? "" : body[svc]) || "").trim().toLowerCase();
      if (!label) continue;
      if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return send(res, 400, { error: `Nama subdomain ${SUB_SERVICES[svc].label} tidak valid. Pakai huruf kecil, angka, atau tanda minus, contoh: ${SUB_SERVICES[svc].def}` });
      const host = `${label}.${cf.zoneName}`;
      if (host === cf.domain) return send(res, 400, { error: `${host} sudah dipakai panel. Pilih nama lain.` });
      if (Object.values(subs).includes(host)) return send(res, 400, { error: `Subdomain ${host} dipakai dua kali. Pilih nama yang berbeda.` });
      if (SUB_SERVICES[svc].stdOnly && !STD_ON) return send(res, 400, { error: `Subdomain ${SUB_SERVICES[svc].label} butuh Alamat panel (port web) aktif di Pengaturan → Umum.` });
      subs[svc] = host;
    }
    if (CF_JOB && !CF_JOB.done) await (CF_JOB.kind === "sub" ? cfRollbackSub(CF_JOB) : cfRollback(CF_JOB));
    CF_JOB = { id: crypto.randomBytes(8).toString("hex"), kind: "sub", domain: cf.zoneName, token: cf.token, subs, tz: tzName(d), steps: cfSubSteps(subs), idx: 0, ctx: { zone: { id: cf.zoneId, name: cf.zoneName } }, created: Date.now(), done: false };
    return send(res, 200, { jobId: CF_JOB.id, steps: CF_JOB.steps });
  }
  if (p === "/api/cloudflare/step" && method === "POST") {
    const job = CF_JOB;
    if (!job || job.id !== body.jobId || job.done) return send(res, 400, { error: "Proses sudah berakhir. Mulai ulang." });
    const step = job.steps[job.idx];
    if (!step || step.key !== body.key) return send(res, 400, { error: "Urutan langkah tidak sesuai." });
    let r;
    try {
      r = job.kind === "sub" ? await cfRunSubStep(job, step.key) : await cfRunStep(job, step.key);
    } catch (e) {
      r = { ok: false, detail: "Terjadi kesalahan: " + e.message };
    }
    if (r.ok === false) {
      const notes = job.kind === "sub" ? await cfRollbackSub(job) : await cfRollback(job);
      r.rolledBack = true;
      r.rollbackNote = "Dibatalkan, pengaturan tetap seperti semula" + (notes.length ? ` (${notes.join(", ")})` : "") + ".";
      logActivity(req, "Cloudflare gagal", `${job.domain}: ${step.label} — ${r.detail}`);
    } else {
      job.idx++;
      if (step.key === "apply") {
        job.done = true;
        logActivity(req, "Cloudflare diterapkan", `${job.domain} → ${job.ctx.ip}${job.https ? " + HTTPS" : ""}`);
      }
      if (step.key === "sapply") {
        job.done = true;
        logActivity(req, "Subdomain layanan diterapkan", r.detail);
      }
    }
    return send(res, 200, Object.assign({ key: step.key }, r));
  }
  if (p === "/api/cloudflare/cancel" && method === "POST") {
    if (CF_JOB && CF_JOB.id === body.jobId && !CF_JOB.done) await (CF_JOB.kind === "sub" ? cfRollbackSub(CF_JOB) : cfRollback(CF_JOB));
    return send(res, 200, { ok: true });
  }
  if (p === "/api/cloudflare/remove" && method === "POST") {
    const d = loadData();
    const s = d.settings || {};
    if (!s.cloudflare) return send(res, 400, { error: "Cloudflare belum dipakai." });
    const dom = s.cloudflare.domain;
    s.publicIp = s.publicIpBeforeCf && s.publicIpBeforeCf !== dom ? s.publicIpBeforeCf : "";
    delete s.cloudflare;
    delete s.publicIpBeforeCf;
    d.settings = s;
    saveData(d);
    httpsDisable();
    try {
      fs.unlinkSync(CF_INI);
    } catch (e) {
      // abaikan
    }
    logActivity(req, "Cloudflare dilepas", `${dom} tidak dipakai lagi, kembali ke ${s.publicIp || "IP otomatis"}`);
    return send(res, 200, { ok: true });
  }

  // --- GenieACS ---
  if (p === "/api/genie/ranges" && method === "PUT") {
    const d = loadData();
    const raw = Array.isArray(body.extra) ? body.extra : String(body.extra || "").split(/[\s,;]+/);
    const r = checkGenieExtra(d, raw);
    if (r.error) return send(res, 400, { error: r.error });
    d.settings = d.settings || {};
    const before = (d.settings.genieExtra || []).join(", ") || "(kosong)";
    d.settings.genieExtra = r.list;
    saveData(d);
    logActivity(req, "Rentang tambahan GenieACS diubah", `${before} → ${r.list.join(", ") || "(kosong)"}`);
    const s2 = await genieSync(d, req);
    if (s2.error) return send(res, 500, { error: s2.error });
    return send(res, 200, { ok: true, value: genieRanges(d).value, changed: !!s2.changed, restarted: !!s2.restarted, skipped: !!s2.skipped });
  }
  if (p === "/api/genie" && method === "GET") {
    if (url.searchParams.get("refresh") === "1") GENIE_CACHE.t = 0;
    return send(res, 200, await genieStatus(loadData()));
  }

  // --- ZeroTier ---
  if (p === "/api/zt" && method === "GET") {
    await ztRefresh(req).catch((e) => console.error("Pemeriksaan ZeroTier gagal:", e.message));
    return send(res, 200, await ztStatus(loadData(), url.searchParams.get("nwid")));
  }
  // --- Aplikasi ---
  if (p === "/api/addons" && method === "GET") {
    const d = loadData();
    return send(res, 200, { list: await addonList(d), job: ADDON_JOB && !ADDON_JOB.done ? { id: ADDON_JOB.id, addon: ADDON_JOB.addon, title: ADDON_JOB.title } : null });
  }
  if (p === "/api/addons/job" && method === "GET") {
    if (!ADDON_JOB) return send(res, 200, { job: null });
    const j = ADDON_JOB;
    const now = Date.now();
    return send(res, 200, { job: { id: j.id, addon: j.addon, action: j.action || "", title: j.title, finishedAt: j.done ? j.finished || 0 : 0, pct: j.pct || 0, cur: j.cur, detail: j.detail || "", steps: j.steps, log: (j.log || []).slice(-120), done: !!j.done, ok: !!j.ok, error: j.error || "", interrupted: !!j.interrupted, elapsed: Math.round(((j.done ? j.finished || now : now) - (j.started || now)) / 1000), quiet: j.done ? 0 : Math.round((now - (j.lastOut || now)) / 1000) } });
  }
  const am = p.match(/^\/api\/addons\/([a-z0-9-]+)(?:\/(install|update|remove|check))?$/);
  if (am && ADDONS[am[1]]) {
    const id = am[1];
    const a = ADDONS[id];
    const action = am[2];
    if (action === "check" && method === "GET") {
      if (!addonInstalled(loadData(), id)) return send(res, 400, { error: `${a.name} belum dipasang.` });
      const checks = await addonCheck(id);
      const bad = checks.filter((x) => x.ok === false).length, warn = checks.filter((x) => x.ok === null).length;
      return send(res, 200, { name: a.name, checks, ok: !bad, bad, warn });
    }
    if (!action && method === "PUT") {
      if (a.kind !== "aplikasi") return send(res, 400, { error: "Aplikasi ini tidak punya alamat sendiri." });
      const v = "/" + String(body.path || "").trim().replace(/^\/+|\/+$/g, "").toLowerCase();
      if (!/^\/[a-z0-9][a-z0-9-]{1,29}$/.test(v)) return send(res, 400, { error: "Alamat 2-30 karakter: huruf kecil, angka, atau minus. Contoh: /acs" });
      if (RESERVED_PATHS.some((r) => v === r || v.startsWith(r + "/"))) return send(res, 400, { error: "Alamat itu dipakai panel." });
      const d = loadData();
      for (const [oid, oa] of Object.entries(ADDONS)) if (oid !== id && oa.kind === "aplikasi" && addonPath(d, oid) === v) return send(res, 400, { error: `Alamat ${v} sudah dipakai ${oa.name}.` });
      const A = (d.settings.addons = d.settings.addons || {});
      const before = addonPath(d, id);
      A[id] = Object.assign({}, A[id] || {}, { path: v });
      saveData(d);
      try {
        const f = addonDir(id) + "/data/panel-link.json";
        if (fs.existsSync(f)) {
          const j = JSON.parse(fs.readFileSync(f, "utf8"));
          j.prefix = v;
          fs.writeFileSync(f, JSON.stringify(j, null, 2));
        }
      } catch (e) {
        // abaikan
      }
      logActivity(req, `Alamat aplikasi ${a.name} diubah`, `${before} → ${v}`);
      return send(res, 200, { ok: true, path: v });
    }
    if (action && method === "POST") {
      if (ADDON_JOB && !ADDON_JOB.done) return send(res, 409, { error: `Masih ada proses berjalan: ${ADDON_JOB.title}. Tunggu sampai selesai.` });
      const d = loadData();
      let steps;
      let label;
      if (action === "install" || action === "update") {
        if (action === "update" && !addonInstalled(d, id)) return send(res, 400, { error: "Aplikasi belum terpasang." });
        if (action === "install" && a.genie) {
          const other = genieApp(d);
          if (other && other !== id) return send(res, 409, { error: `${ADDONS[other].name} sudah terpasang. ${a.name} dan ${ADDONS[other].name} memakai GenieACS yang sama, jadi tidak bisa dipasang bersamaan. Lepas ${ADDONS[other].name} dulu.` });
          if (!other && genieOn()) return send(res, 409, { error: `GenieACS sudah ada di VPS ini (dipasang di luar panel). ${a.name} tidak dipasang agar GenieACS yang ada tidak tertimpa.` });
        }
        steps = a.kind === "aplikasi" ? appSteps(id, action, req) : sysSteps(id, action);
        label = action === "install" ? "dipasang" : "diperbarui";
      } else if (action === "remove") {
        steps = a.kind === "aplikasi" ? appSteps(id, "remove", req, !!body.purge) : sysSteps(id, "remove", !!body.purge);
        label = "dilepas";
      } else return send(res, 405, { error: "Pakai GET untuk pemeriksaan." });
      const job = { id: crypto.randomBytes(6).toString("hex"), addon: id, action, title: `Aplikasi ${a.name} ${label}`, log: [], steps: [], pct: 0, req, created: Date.now() };
      runJob(job, steps).catch((e) => {
        job.done = true;
        job.error = e.message;
      });
      return send(res, 200, { ok: true, id: job.id });
    }
  }
  // --- Pembaruan ---
  if (p === "/api/updates" && method === "GET") {
    if (url.searchParams.get("refresh") === "1" || !UPDATES) await checkUpdates();
    return send(res, 200, Object.assign({}, UPDATES, { canSelfUpdate: !!sourceDir(), version: VERSION }));
  }
  if (p === "/api/updates/panel" && method === "POST") {
    if (ADDON_JOB && !ADDON_JOB.done) return send(res, 409, { error: `Masih ada proses berjalan: ${ADDON_JOB.title}. Tunggu sampai selesai.` });
    if (!sourceDir()) return send(res, 400, { error: "Folder repo tidak diketahui. Perbarui sekali lewat SSH: cd /root/gerbangku && git pull && bash install-panel.sh" });
    const job = { id: crypto.randomBytes(6).toString("hex"), addon: "", action: "selfupdate", title: "Panel diperbarui", log: [], steps: [], pct: 0, req, created: Date.now() };
    runJob(job, selfUpdateSteps()).catch((e) => {
      job.done = true;
      job.error = e.message;
    });
    return send(res, 200, { ok: true, id: job.id });
  }
  // --- Port standar 80/443 ---
  if (p === "/api/stdports" && method === "POST") {
    if (ADDON_JOB && !ADDON_JOB.done) return send(res, 409, { error: `Masih ada proses berjalan: ${ADDON_JOB.title}. Tunggu sampai selesai.` });
    const on = !!body.enable;
    let want = null;
    if (on && (body.http !== undefined || body.https !== undefined)) {
      const d0 = loadData();
      const cur = stdConf(d0);
      want = { http: body.http === undefined || body.http === "" ? cur.http : parseInt(body.http, 10), https: body.https === undefined || body.https === "" ? cur.https : parseInt(body.https, 10) };
      const bad = stdPortCheck(d0, want.http, want.https);
      if (bad) return send(res, 400, { error: bad });
    }
    const tt = want ? `Port panel ${want.http}/${want.https}` : "Port standar";
    const job = { id: crypto.randomBytes(6).toString("hex"), addon: "", action: on ? "on" : "off", title: on ? `${tt} diaktifkan` : "Port standar dimatikan", log: [], steps: [], pct: 0, req, created: Date.now() };
    runJob(job, on ? stdOnSteps(want) : stdOffSteps()).catch((e) => {
      job.done = true;
      job.error = e.message;
    });
    return send(res, 200, { ok: true, id: job.id });
  }
  if (p === "/api/zt/free" && method === "GET") {
    await ztRefresh(req).catch(() => {});
    const r = await ztPending(loadData());
    if (r.error) return send(res, 400, { error: r.error });
    return send(res, 200, r);
  }
  if (p === "/api/zt/use" && method === "POST") {
    const d = loadData();
    const r = await ztUse(d, String(body.nwid || "").trim().toLowerCase());
    if (r.error) {
      logActivity(req, "ZeroTier gagal dihubungkan", r.error);
      return send(res, 400, { error: r.error });
    }
    saveData(d);
    await applyAll(d);
    saveData(d);
    logActivity(req, "ZeroTier dihubungkan", `Jaringan ${d.settings.zt.name || d.settings.zt.nwid} (${r.subnet}) · IP VPS ${r.vpsIp}`);
    return send(res, 200, r);
  }
  // Buat jaringan baru di controller VPS (opsional langsung dihubungkan)
  if (p === "/api/zt/networks" && method === "POST") {
    const d = loadData();
    const r = await ztCreateNetwork(d, body);
    if (r.error) return send(res, 400, { error: r.error });
    logActivity(req, "Jaringan ZeroTier dibuat", `${String(body.name || "").trim()} · ${r.subnet} · ${r.nwid}`);
    if (body.connect && !ztCfg(d)) {
      const u = await ztUse(d, r.nwid);
      if (u.error) return send(res, 200, { ok: true, nwid: r.nwid, connectError: u.error });
      saveData(d);
      await applyAll(d);
      saveData(d);
      logActivity(req, "ZeroTier dihubungkan", `Jaringan ${d.settings.zt.name || r.nwid} (${u.subnet}) · IP VPS ${u.vpsIp}`);
      return send(res, 200, { ok: true, nwid: r.nwid, connected: true, vpsIp: u.vpsIp, ready: u.ready });
    }
    return send(res, 200, { ok: true, nwid: r.nwid });
  }
  // Hapus jaringan dari controller (jaringan aktif: VPS dilepas dulu, tanpa router ZeroTier)
  const zn = p.match(/^\/api\/zt\/networks\/([0-9a-f]{16})$/);
  if (zn && method === "DELETE") {
    const nwid = zn[1];
    const d = loadData();
    const z = ztCfg(d);
    if (z && z.nwid === nwid) {
      const n = d.sites.filter(isZt).length;
      if (n) return send(res, 400, { error: `Jaringan ini dipakai ${n} router. Pindahkan router itu ke L2TP atau hapus dulu.` });
      await ztApi("DELETE", `/network/${nwid}`);
      delete d.settings.zt;
      saveData(d);
      await ensureLoAddr(d);
    }
    const c = await ztApi("GET", `/controller/network/${nwid}`);
    const r = await ztApi("DELETE", `/controller/network/${nwid}`);
    if (!r.ok && r.status !== 404) return send(res, 500, { error: "Controller ZeroTier menolak: " + r.error });
    logActivity(req, "Jaringan ZeroTier dihapus", `${(c.ok && c.json.name) || nwid} (${nwid})`);
    return send(res, 200, { ok: true });
  }
  // Ubah jaringan (jaringan panel atau jaringan lain di controller): nama, akses, rentang IP, pool, DNS
  if (p === "/api/zt/network" && method === "PUT") {
    const d = loadData();
    const z = await ztTarget(d, body.nwid);
    if (!z) return send(res, 400, { error: body.nwid ? "Jaringan tidak ditemukan di controller." : "ZeroTier belum dihubungkan." });
    const cur = await ztApi("GET", `/controller/network/${z.nwid}`);
    if (!cur.ok) return send(res, 500, { error: "Tidak bisa membaca jaringan: " + cur.error });
    const C = cur.json;
    const upd = {};
    const changes = [];
    if (body.name !== undefined) {
      const name = String(body.name || "").trim();
      if (!/^[\w .-]{1,64}$/.test(name)) return send(res, 400, { error: "Nama jaringan 1-64 karakter: huruf, angka, spasi, titik, minus, atau garis bawah." });
      if ((C.name || "") !== name) { upd.name = name; changes.push(`nama ${C.name || "-"} → ${name}`); }
    }
    if (body.private !== undefined) {
      const priv = body.private !== false;
      if ((C.private !== false) !== priv) { upd.private = priv; changes.push(priv ? "akses → private" : "akses → PUBLIC"); }
    }
    let sub = parseCidr(z.subnet);
    if (body.subnet !== undefined && String(body.subnet).trim() !== z.subnet) {
      // rentang lama tidak dihitung bentrok dengan dirinya sendiri
      const chk = ztSubnetCheck(d, String(body.subnet).trim());
      if (chk.error) return send(res, 400, { error: chk.error });
      sub = chk.sub;
      upd.routes = (C.routes || []).filter((r) => r.via).concat([{ target: sub.text, via: null }]);
      changes.push(`rentang ${z.subnet || "-"} → ${sub.text}`);
    }
    if (!sub && (body.poolStart || body.poolEnd)) return send(res, 400, { error: "Isi rentang IP jaringan dulu." });
    if (sub && (body.poolStart !== undefined || body.poolEnd !== undefined || upd.routes)) {
      const pool = ztPoolOf(sub, body.poolStart, body.poolEnd);
      if (pool.error) return send(res, 400, { error: pool.error });
      const old = (C.ipAssignmentPools || [])[0] || {};
      if (old.ipRangeStart !== pool.start || old.ipRangeEnd !== pool.end) {
        upd.ipAssignmentPools = [{ ipRangeStart: pool.start, ipRangeEnd: pool.end }];
        upd.v4AssignMode = { zt: true };
        changes.push(`pool ${pool.start} - ${pool.end}`);
      }
    }
    if (body.dns !== undefined) {
      const dom = String((body.dns && body.dns.domain) || "").trim().toLowerCase();
      const servers = String((body.dns && body.dns.servers) || "").split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
      if (dom && !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(dom)) return send(res, 400, { error: "Domain DNS tidak valid, contoh: zt.lokal" });
      for (const x of servers) if (ipToInt(x) === null) return send(res, 400, { error: `Server DNS ${x} bukan alamat IPv4.` });
      if (servers.length && !dom) return send(res, 400, { error: "Isi domain DNS bila mengisi server DNS." });
      const od = C.dns || {};
      if ((od.domain || "") !== dom || JSON.stringify(od.servers || []) !== JSON.stringify(servers)) {
        upd.dns = { domain: dom, servers };
        changes.push(dom ? `DNS ${dom} (${servers.join(", ") || "-"})` : "DNS dikosongkan");
      }
    }
    if (!Object.keys(upd).length) return send(res, 200, { ok: true, changed: false });
    const r = await ztApi("POST", `/controller/network/${z.nwid}`, upd);
    if (!r.ok) return send(res, 500, { error: "Gagal menyimpan ke controller ZeroTier: " + r.error });
    const d2 = loadData();
    if (z.active && upd.name && d2.settings && d2.settings.zt) { d2.settings.zt.name = upd.name; saveData(d2); }
    logActivity(req, "Jaringan ZeroTier diubah", `${C.name || z.nwid} · ${changes.join(" · ")}`);
    // Rentang/pool jaringan panel berubah: IP VPS, router, perangkat lain, dan route disesuaikan otomatis
    let adj = null;
    if (z.active && (upd.routes || upd.ipAssignmentPools)) adj = await ztRefresh(req).catch((e) => ({ error: e.message }));
    return send(res, 200, { ok: true, changed: true, notes: (adj && adj.notes) || [], error: (adj && adj.error) || "" });
  }
  // Pindahan dari ZTNET: salin nama, lalu lepas ZTNET (proses berjalan di latar belakang)
  if (p === "/api/zt/ztnet-remove" && method === "POST") {
    if (ADDON_JOB && !ADDON_JOB.done) return send(res, 409, { error: `Masih ada proses berjalan: ${ADDON_JOB.title}. Tunggu sampai selesai.` });
    const job = { id: crypto.randomBytes(6).toString("hex"), addon: "zerotier", action: "ztnet", title: "ZTNET dilepas", log: [], steps: [], pct: 0, req, created: Date.now() };
    runJob(job, ztnetRemoveSteps(!!body.dropDb)).catch((e) => {
      job.done = true;
      job.error = e.message;
    });
    return send(res, 200, { ok: true, id: job.id });
  }
  // Setujui / cabut izin anggota dan ubah IP-nya
  const zm = p.match(/^\/api\/zt\/member\/([0-9a-f]{10})$/);
  if (zm && method === "DELETE") {
    const node = zm[1];
    const d = loadData();
    const z = await ztTarget(d, url.searchParams.get("nwid"));
    if (!z) return send(res, 400, { error: "Jaringan ZeroTier tidak ditemukan." });
    if (z.active && node === z.vpsNode) return send(res, 400, { error: "VPS tidak bisa dihapus dari jaringan." });
    const site = z.active ? d.sites.find((x) => x.ztNode === node) : null;
    if (site) return send(res, 400, { error: `Perangkat ini dipakai router "${site.name}". Lepas dulu dari router itu.` });
    const r = await ztApi("DELETE", `/controller/network/${z.nwid}/member/${node}`);
    if (!r.ok && r.status !== 404) return send(res, 500, { error: "Controller ZeroTier menolak: " + r.error });
    const nm = ztMetaOf(d, node).name;
    if (d.ztMembers) delete d.ztMembers[node];
    saveData(d);
    logActivity(req, "Perangkat ZeroTier dihapus", `${nm ? nm + " · " : ""}${node}`);
    return send(res, 200, { ok: true });
  }
  if (zm && method === "POST") {
    const node = zm[1];
    const d = loadData();
    const z = await ztTarget(d, url.searchParams.get("nwid") || body.nwid);
    if (!z) return send(res, 400, { error: "Jaringan ZeroTier tidak ditemukan." });
    if (z.active && node === z.vpsNode) return send(res, 400, { error: "Izin dan IP VPS diatur otomatis oleh panel." });
    const site = z.active ? d.sites.find((x) => isZt(x) && x.ztNode === node) : null;
    const mi = await ztMemberIps(z.nwid);
    if (mi.error) return send(res, 500, { error: mi.error });
    const m = mi.members[node];
    if (!m) return send(res, 404, { error: "Perangkat tidak ada di jaringan ini." });
    const upd = {};
    const notes = [];
    // Nama & catatan disimpan di panel (bukan di controller)
    let metaCh = false;
    if (body.name !== undefined || body.note !== undefined) {
      const meta = ztMeta(d);
      const curm = meta[node] || {};
      const nm = body.name !== undefined ? String(body.name || "").trim().slice(0, 64) : curm.name || "";
      const nt = body.note !== undefined ? String(body.note || "").trim().slice(0, 200) : curm.note || "";
      if (nm !== (curm.name || "") || nt !== (curm.note || "")) {
        if (nm !== (curm.name || "")) notes.push(`nama ${curm.name || "-"} → ${nm || "-"}`);
        if (nt !== (curm.note || "")) notes.push("catatan diubah");
        if (nm || nt) meta[node] = Object.assign({}, curm, { name: nm, note: nt });
        else delete meta[node];
        metaCh = true;
      }
    }
    if (typeof body.authorized === "boolean" && body.authorized !== !!m.authorized) {
      upd.authorized = body.authorized;
      notes.push(body.authorized ? "disetujui" : "izin dicabut");
      // Disetujui tapi belum punya IP: langsung beri IP kosong di rentang (tidak menunggu controller)
      if (body.authorized && body.ip === undefined && !(m.ipAssignments || []).length) {
        const sub = parseCidr(z.subnet);
        const used = new Set();
        for (const o of Object.values(mi.members)) for (const ip of o.ipAssignments || []) used.add(ip);
        const ip = sub && ztFreeIp(sub, used, 100);
        if (ip) {
          upd.ipAssignments = [ip];
          notes.push(`IP ${ip}`);
        }
      }
    }
    if (body.ip !== undefined) {
      const ip = String(body.ip || "").trim();
      const sub = parseCidr(z.subnet);
      if (!sub) return send(res, 400, { error: "Jaringan ini belum punya rentang IP. Atur di Pengaturan jaringan dulu." });
      const n = ipToInt(ip);
      if (n === null || !inSubnet(ip, sub)) return send(res, 400, { error: `IP harus di dalam rentang ${z.subnet}.` });
      if (n === sub.net || n === sub.net + sub.size - 1) return send(res, 400, { error: "IP itu alamat jaringan/broadcast, pilih yang lain." });
      if (ip === z.vpsIp) return send(res, 400, { error: "IP itu dipakai VPS." });
      for (const [id, o] of Object.entries(mi.members)) if (id !== node && (o.ipAssignments || []).includes(ip)) return send(res, 400, { error: `IP ${ip} sudah dipakai perangkat ${id}.` });
      if (!((m.ipAssignments || []).length === 1 && m.ipAssignments[0] === ip)) {
        upd.ipAssignments = [ip];
        notes.push(`IP ${(m.ipAssignments || []).join(", ") || "-"} → ${ip}`);
      }
    }
    if (!Object.keys(upd).length) {
      if (metaCh) {
        saveData(d);
        logActivity(req, "Perangkat ZeroTier diubah", `${node} · ${notes.join(" · ")}`);
      }
      return send(res, 200, { ok: true, changed: metaCh });
    }
    if (metaCh) saveData(d);
    const r = await ztApi("POST", `/controller/network/${z.nwid}/member/${node}`, upd);
    if (!r.ok) return send(res, 500, { error: "Gagal menyimpan ke controller ZeroTier: " + r.error });
    if (site && upd.ipAssignments) {
      site.ztIp = upd.ipAssignments[0];
      const sr = await syncZtRoutes(d);
      if (sr.error) console.error("Sinkron route ZeroTier gagal:", sr.error);
      saveData(d);
      await applyFirewall(d);
    }
    ztPingAll(loadData()).catch(() => {});
    logActivity(req, "Anggota ZeroTier diubah", `${site ? site.name : node} · ${notes.join(" · ")}`);
    return send(res, 200, { ok: true, changed: true });
  }
  if (p === "/api/zt/leave" && method === "POST") {
    const d = loadData();
    const z = ztCfg(d);
    if (!z) return send(res, 400, { error: "ZeroTier belum dihubungkan." });
    const n = d.sites.filter(isZt).length;
    if (n) return send(res, 400, { error: `Masih ada ${n} router yang memakai ZeroTier. Pindahkan ke L2TP atau hapus dulu.` });
    await ztApi("DELETE", `/network/${z.nwid}`);
    delete d.settings.zt;
    saveData(d);
    await ensureLoAddr(d);
    logActivity(req, "ZeroTier dilepas", `VPS keluar dari jaringan ${z.name || z.nwid}`);
    return send(res, 200, { ok: true });
  }

  // --- Tambah router ---
  if (p === "/api/sites" && method === "POST") {
    const d = loadData();
    const err = validateSite(d, body, null);
    if (err) return send(res, 400, { error: err });
    const sub = parseCidr(body.realSubnet);
    const tunnelIp = allocTunnelIp(d);
    if (!tunnelIp) {
      const T = tun(d);
      return send(res, 400, { error: `Slot VPN penuh (maksimal ${T.last - T.first + 1} router untuk ${T.net}). Perbesar jaringan VPN di Pengaturan.` });
    }
    const custom = String(body.virtualSubnet || "").trim();
    const virtualSubnet = custom ? parseCidr(custom).text : allocVirtual(d, sub.prefix);
    if (!virtualSubnet) return send(res, 400, { error: `Rentang IP virtual ${vcfg(d).text} penuh. Perbesar jumlah router di Pengaturan → Jaringan.` });
    let base = String(body.name).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 20) || "router";
    let username = "gbk-" + base;
    let i = 2;
    const manualUsers = manualChapEntries().users;
    while (d.sites.some((s) => s.username === username) || manualUsers.has(username)) username = `gbk-${base}-${i++}`;
    const site = {
      id: crypto.randomBytes(6).toString("hex"),
      name: String(body.name).trim(),
      note: String(body.note || "").trim().slice(0, 120),
      username,
      password: randomPassword(16),
      tunnelIp,
      realSubnet: sub.text,
      virtualSubnet,
      forwards: [],
      createdAt: new Date().toISOString(),
      installedAt: null,
      transport: ["zt", "wg"].includes(body.transport) ? body.transport : "l2tp",
      ...(body.netmap === false ? { netmap: false } : {}),
      ztNode: "",
      ztIp: "",
    };
    ensureJoinKey(site);
    if (isWg(site)) {
      const r = wgPrepare(d, site);
      if (r.error) return send(res, 400, { error: r.error });
    }
    d.sites.push(site);
    saveData(d);
    tgEvent(d, "routerAdd", `➕ <b>ROUTER DITAMBAH</b>\n${escHtml(site.name)} · ${TR_LABEL[trOf(site)]} · virtual ${site.virtualSubnet}`);
    logActivity(req, "Router ditambah", `${site.name} · ${TR_LABEL[trOf(site)]}${isWg(site) ? " " + site.wgIp : ""} · ONT ${site.realSubnet} → virtual ${site.virtualSubnet}`);
    let bindError = "";
    if (isZt(site) && String(body.ztNode || "").trim()) {
      const r = await ztBind(d, site, body.ztNode);
      if (r.error) bindError = r.error;
      else logActivity(req, "Router ZeroTier disetujui", `${site.name} · node ${site.ztNode} · IP ${site.ztIp}`);
      saveData(d);
    }
    await applyAll(d);
    const st = settings(d);
    return send(res, 200, { ok: true, site: siteView(site, st, await siteLinks(d), loadHistory()), bindError });
  }

  // --- Port forwarding ---
  const mf = p.match(/^\/api\/sites\/([a-f0-9]{12})\/forwards(\/([a-f0-9]{8}))?$/);
  if (mf) {
    const d = loadData();
    const site = d.sites.find((s) => s.id === mf[1]);
    if (!site) return send(res, 404, { error: "Router tidak ditemukan." });
    site.forwards = site.forwards || [];
    if (!mf[3] && method === "POST") {
      const r = validateForward(d, site, body);
      if (r.error) return send(res, 400, { error: r.error });
      site.forwards.push(r.fwd);
      saveData(d);
      logActivity(req, "Remote ditambah", `${site.name}: ${r.fwd.label} · port publik ${r.fwd.publicPort} → ${fwdTarget(site, r.fwd)}:${r.fwd.targetPort}`);
      await applyAll(d);
      return send(res, 200, { ok: true });
    }
    if (mf[3] && method === "PUT") {
      const i = site.forwards.findIndex((x) => x.id === mf[3]);
      if (i < 0) return send(res, 404, { error: "Port forwarding tidak ditemukan." });
      const old = site.forwards[i];
      const r = validateForward(d, site, body, old);
      if (r.error) return send(res, 400, { error: r.error });
      site.forwards[i] = r.fwd;
      saveData(d);
      logActivity(req, "Remote diubah", `${site.name}: ${r.fwd.label} · port publik ${r.fwd.publicPort} → ${fwdTarget(site, r.fwd)}:${r.fwd.targetPort}${r.fwd.allowFrom ? " · hanya dari " + r.fwd.allowFrom : ""}`);
      await applyAll(d);
      return send(res, 200, { ok: true });
    }
    if (mf[3] && method === "DELETE") {
      const f = site.forwards.find((x) => x.id === mf[3]);
      if (!f) return send(res, 404, { error: "Port forwarding tidak ditemukan." });
      site.forwards = site.forwards.filter((x) => x.id !== mf[3]);
      saveData(d);
      logActivity(req, "Remote dihapus", `${site.name}: ${f.label} · port publik ${f.publicPort}`);
      await applyAll(d);
      return send(res, 200, { ok: true });
    }
  }

  // --- Ubah / hapus / tes / riwayat router ---
  const m = p.match(/^\/api\/sites\/([a-f0-9]{12})(\/(test|test-plan|test-step|reset-password|history|zt-pending|zt-bind|zt-script-done|wg-rekey|wg-script-done|script-done))?$/);
  if (m) {
    const d = loadData();
    const site = d.sites.find((s) => s.id === m[1]);
    if (!site) return send(res, 404, { error: "Router tidak ditemukan." });
    const action = m[3];

    if (!action && method === "PUT") {
      const err = validateSite(d, body, site);
      if (err) return send(res, 400, { error: err });
      const sub = parseCidr(body.realSubnet);
      const removed = [];
      const custom = String(body.virtualSubnet || "").trim();
      let newVirt = site.virtualSubnet;
      if (custom) newVirt = parseCidr(custom).text;
      else if (sub.prefix !== parseCidr(site.virtualSubnet).prefix || !cidrCovers(vcfg(d).range, parseCidr(site.virtualSubnet))) {
        newVirt = allocVirtual(d, sub.prefix, site.id);
        if (!newVirt) return send(res, 400, { error: `Rentang IP virtual ${vcfg(d).text} penuh. Perbesar jumlah router di Pengaturan → Jaringan.` });
      }
      const changes = [];
      const newName = String(body.name).trim();
      if (newName !== site.name) changes.push(`nama ${site.name} → ${newName}`);
      if (sub.text !== site.realSubnet) {
        changes.push(`subnet LAN ${site.realSubnet} → ${sub.text}`);
        if (site.installedAt) site.netStale = true;
      }
      if (newVirt !== site.virtualSubnet) {
        changes.push(`IP virtual ${site.virtualSubnet} → ${newVirt}`);
        removed.push(site.virtualSubnet);
        site.virtualSubnet = newVirt;
        if (site.installedAt) site.netStale = true;
      }
      if (body.netmap !== undefined && (body.netmap !== false) !== (site.netmap !== false)) {
        changes.push(body.netmap === false ? "NETMAP dimatikan" : "NETMAP diaktifkan");
        if (body.netmap === false) site.netmap = false;
        else delete site.netmap;
        if (site.installedAt) site.netStale = true;
      }
      const newNote = String(body.note || "").trim().slice(0, 120);
      if (newNote !== (site.note || "")) changes.push("catatan");
      site.name = newName;
      site.note = newNote;
      site.realSubnet = sub.text;
      // Ganti jalur L2TP <-> ZeroTier
      let bindError = "";
      if (["zt", "l2tp", "wg"].includes(body.transport)) {
        const was = trOf(site);
        if (body.transport !== was) {
          changes.push(`jalur ${TR_LABEL[was]} → ${TR_LABEL[body.transport]}`);
          if (was === "zt") {
            await ztUnbind(d, site);
            ZT_ONLINE.delete(site.id);
          }
          site.transport = body.transport;
          ensureJoinKey(site);
          if (isWg(site)) {
            const r = wgPrepare(d, site);
            if (r.error) return send(res, 400, { error: r.error });
            changes.push(`IP WireGuard ${site.wgIp}`);
          }
          delete site.wgStale;
        }
      }
      const node = String(body.ztNode || "").trim().toLowerCase();
      if (isZt(site) && node && node !== site.ztNode) {
        const r = await ztBind(d, site, node);
        if (r.error) bindError = r.error;
        else changes.push(`node ZeroTier ${node}`);
      }
      saveData(d);
      logActivity(req, "Router diubah", `${site.name}${changes.length ? ": " + changes.join(", ") : " (tanpa perubahan)"}`);
      await applyAll(d, removed);
      saveData(d);
      return send(res, 200, { ok: true, bindError });
    }
    if (!action && method === "DELETE") {
      if (isZt(site)) {
        await ztUnbind(d, site);
        ZT_ONLINE.delete(site.id);
      }
      d.sites = d.sites.filter((s) => s.id !== site.id);
      saveData(d);
      logActivity(req, "Router dihapus", `${site.name} · ${site.virtualSubnet}`);
      tgEvent(d, "routerAdd", `🗑️ <b>ROUTER DIHAPUS</b>\n${escHtml(site.name)} · virtual ${site.virtualSubnet}`);
      await applyAll(d, [site.virtualSubnet]);
      return send(res, 200, { ok: true });
    }
    if (action === "reset-password" && method === "POST") {
      site.password = randomPassword(16);
      saveData(d);
      logActivity(req, "Password VPN diganti", site.name);
      await applyAll(d);
      return send(res, 200, { ok: true });
    }
    if (action === "zt-pending" && method === "GET") {
      await ztRefresh(req).catch(() => {});
      const r = await ztPending(loadData());
      if (r.error) return send(res, 400, { error: r.error });
      return send(res, 200, r);
    }
    if (action === "wg-rekey" && method === "POST") {
      if (!isWg(site)) return send(res, 400, { error: "Router ini tidak memakai WireGuard." });
      Object.assign(site, (({ priv, pub }) => ({ wgPriv: priv, wgPub: pub }))(wgKeypair()));
      site.wgStale = true;
      saveData(d);
      logActivity(req, "Kunci WireGuard router dibuat ulang", site.name);
      await applyAll(d);
      return send(res, 200, { ok: true });
    }
    if (action === "script-done" && method === "POST") {
      delete site.netStale;
      delete site.wgStale;
      delete site.ztStale;
      saveData(d);
      return send(res, 200, { ok: true });
    }
    if (action === "wg-script-done" && method === "POST") {
      delete site.netStale;
      delete site.wgStale;
      saveData(d);
      logActivity(req, "Script WireGuard dipasang ulang", site.name);
      return send(res, 200, { ok: true });
    }
    if (action === "zt-script-done" && method === "POST") {
      delete site.netStale;
      delete site.ztStale;
      saveData(d);
      logActivity(req, "Script ZeroTier dipasang ulang", site.name);
      return send(res, 200, { ok: true });
    }
    if (action === "zt-bind" && method === "POST") {
      if (!isZt(site)) return send(res, 400, { error: "Router ini memakai L2TP." });
      await ztRefresh(req).catch(() => {});
      const d2 = loadData();
      const s2 = d2.sites.find((x) => x.id === site.id);
      if (!s2) return send(res, 404, { error: "Router tidak ditemukan." });
      const r = await ztBind(d2, s2, body.node);
      if (r.error) return send(res, 400, { error: r.error });
      saveData(d2);
      logActivity(req, "Router ZeroTier disetujui", `${s2.name} · node ${s2.ztNode} · IP ${s2.ztIp}`);
      await applyFirewall(d2);
      ztPingAll(d2).catch(() => {});
      return send(res, 200, { ok: true, ip: r.ip });
    }
    if (action === "history" && method === "GET") {
      return send(res, 200, siteHistory(site, loadHistory(), Date.now(), tzName(d)));
    }
    if (action === "test-plan" && method === "GET") {
      return send(res, 200, { steps: testPlan(site) });
    }
    if (action === "test-step" && method === "POST") {
      const step = testPlan(site).find((x) => x.key === body.key);
      if (!step) return send(res, 400, { error: "Langkah tes tidak dikenal." });
      const r = await runTestStep(site, step.key, settings(d));
      return send(res, 200, Object.assign({ key: step.key }, r));
    }
    if (action === "test" && method === "POST") {
      const st = settings(d);
      const links = await siteLinks(d);
      const result = { online: !!links[site.id], iface: links[site.id] || "", steps: [] };
      for (const step of testPlan(site)) {
        const r = await runTestStep(site, step.key, st);
        result.steps.push({ label: step.label, ok: r.ok, detail: r.detail });
      }
      return send(res, 200, result);
    }
  }

  // --- Pengaturan ---
  // --- WireGuard ---
  if (p === "/api/wg" && method === "GET") {
    return send(res, 200, await wgStatus(loadData()));
  }
  if (p === "/api/wg" && method === "PUT") {
    const d = loadData();
    const w = wgCfg(d);
    if (!w) return send(res, 400, { error: "WireGuard belum terpasang." });
    const ch = [];
    let stale = false;
    if (body.port !== undefined) {
      const port = parseInt(body.port, 10);
      if (!(port === 443 || (port >= 1024 && port <= 65535))) return send(res, 400, { error: "Port UDP 443, atau 1024 sampai 65535." });
      if ([PORT, 1701, 500, 4500, 9993, ACS_PORT].includes(port)) return send(res, 400, { error: `Port ${port} sudah dipakai layanan lain di VPS.` });
      if (port !== w.port) { ch.push(`port UDP ${w.port} → ${port}`); w.port = port; stale = true; for (const x of d.devices || []) x.stale = true; }
    }
    if (body.subnet !== undefined && String(body.subnet).trim() !== w.subnet) return send(res, 400, { error: "WireGuard memakai jaringan VPN panel. Ubah di Pengaturan → Jaringan." });
    if (!ch.length) return send(res, 200, { ok: true, changed: false });
    const n = d.sites.filter(isWg).length;
    if (stale) for (const o of d.sites.filter(isWg)) o.wgStale = true;
    saveData(d);
    const r = await wgApply(d);
    await genieSync(d).catch(() => {});
    logActivity(req, "WireGuard diubah", ch.join(" · ") + (n ? ` · ${n} router perlu pasang ulang script` : ""));
    return send(res, 200, { ok: true, changed: true, stale: n, error: r.error || "" });
  }
  // --- Perangkat WireGuard (HP, laptop) ---
  if (p === "/api/wg/devices" && method === "GET") {
    const d = loadData();
    await wgPoll();
    const T = tun(d);
    return send(res, 200, { list: (d.devices || []).map((x) => devView(d, x)), slots: T.devLast - T.devFirst + 1, range: `${intToIp(T.devFirst)} – ${intToIp(T.devLast)}`, allowed: devAllowed(d), ready: !!wgCfg(d) });
  }
  if (p === "/api/wg/devices" && method === "POST") {
    const d = loadData();
    if (!wgCfg(d)) return send(res, 400, { error: "WireGuard belum siap di VPS." });
    const n = devName(d, body.name);
    if (n.error) return send(res, 400, n);
    const ip = devAllocIp(d);
    if (!ip) return send(res, 400, { error: "Slot perangkat WireGuard penuh. Perbesar jaringan VPN di Pengaturan → Jaringan." });
    const k = wgKeypair();
    const x = { id: crypto.randomBytes(4).toString("hex"), name: n.name, ip, priv: k.priv, pub: k.pub, createdAt: new Date().toISOString() };
    d.devices = (d.devices || []).concat([x]);
    saveData(d);
    const r = await wgApply(d);
    await applyFirewall(d);
    logActivity(req, "Perangkat WireGuard ditambah", `${x.name} · ${x.ip}`);
    return send(res, 200, { ok: true, device: devView(d, x), conf: devConf(d, x), error: r.error || "" });
  }
  const md = p.match(/^\/api\/wg\/devices\/([a-f0-9]{8})(\/(conf|rekey))?$/);
  if (md) {
    const d = loadData();
    const x = (d.devices || []).find((y) => y.id === md[1]);
    if (!x) return send(res, 404, { error: "Perangkat tidak ditemukan." });
    if (md[3] === "conf" && method === "GET") {
      if (url.searchParams.get("seen")) { delete x.stale; saveData(d); }
      return send(res, 200, { conf: devConf(d, x), file: `${x.name.replace(/[^\w-]+/g, "-").replace(/^-|-$/g, "").slice(0, 30) || "perangkat"}.conf` });
    }
    if (md[3] === "rekey" && method === "POST") {
      const k = wgKeypair();
      x.priv = k.priv;
      x.pub = k.pub;
      delete x.stale;
      saveData(d);
      await wgApply(d);
      logActivity(req, "Kunci perangkat WireGuard diganti", x.name);
      return send(res, 200, { ok: true, conf: devConf(d, x) });
    }
    if (!md[3] && method === "PUT") {
      const n = devName(d, body.name, x);
      if (n.error) return send(res, 400, n);
      if (n.name !== x.name) logActivity(req, "Perangkat WireGuard diubah", `${x.name} → ${n.name}`);
      x.name = n.name;
      saveData(d);
      await wgApply(d);
      return send(res, 200, { ok: true });
    }
    if (!md[3] && method === "DELETE") {
      d.devices = d.devices.filter((y) => y !== x);
      saveData(d);
      await wgApply(d);
      await run("ip", ["route", "del", `${x.ip}/32`, "dev", WG_IFACE]);
      logActivity(req, "Perangkat WireGuard dihapus", `${x.name} · ${x.ip}`);
      return send(res, 200, { ok: true });
    }
  }
  // --- Kesehatan VPS ---
  if (p === "/api/health" && method === "GET") {
    const d = loadData();
    const c = healthConf(d);
    const st = healthStateLoad();
    return send(res, 200, Object.assign(await vpsHealth(d), { conf: c, lastSent: st.lastSent || null, next: c.enabled ? (st.lastSent ? healthNext(d) : st.firstDue || healthNext(d)) : null, tgActive: tgConfig(d).active, problems: Object.keys(st.alerts || {}) }));
  }
  if (p === "/api/health" && method === "PUT") {
    const d = loadData();
    const old = healthConf(d);
    const h = (d.settings.health = Object.assign({}, d.settings.health || {}));
    if (body.enabled !== undefined) h.enabled = body.enabled !== false;
    if (body.alerts !== undefined) h.alerts = body.alerts !== false;
    if (body.days !== undefined) {
      const v = parseInt(body.days, 10);
      if (!(v >= 1 && v <= 30)) return send(res, 400, { error: "Interval 1 sampai 30 hari." });
      h.days = v;
    }
    if (body.time !== undefined) {
      if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(String(body.time))) return send(res, 400, { error: "Jam kirim tidak valid, contoh 08:00." });
      h.time = String(body.time);
    }
    saveData(d);
    const c = healthConf(d);
    // jadwal pertama dihitung ulang bila interval/jam berubah dan belum pernah terkirim
    const st = healthStateLoad();
    if (!st.lastSent || old.time !== c.time) { delete st.firstDue; if (!st.lastSent) st.firstDue = healthNext(d, Date.now()); healthStateSave(st); }
    const ch = [];
    if (old.enabled !== c.enabled) ch.push(c.enabled ? "laporan aktif" : "laporan mati");
    if (old.days !== c.days || old.time !== c.time) ch.push(`tiap ${c.days} hari jam ${c.time}`);
    if (old.alerts !== c.alerts) ch.push(c.alerts ? "peringatan aktif" : "peringatan mati");
    if (ch.length) logActivity(req, "Laporan kesehatan VPS diubah", ch.join(" · "));
    return send(res, 200, { ok: true, next: c.enabled ? (st.lastSent ? healthNext(d) : st.firstDue) : null });
  }
  if (p === "/api/health/send" && method === "POST") {
    const d = loadData();
    const tg = tgConfig(d);
    if (!tg.active) return send(res, 400, { error: "Telegram belum diatur atau nonaktif." });
    const x = await vpsHealth(d);
    const r = await tgSend(tg, healthMsg(d, x, "test"));
    if (!r.ok) return send(res, 400, { error: r.error });
    logActivity(req, "Laporan kesehatan VPS dikirim (uji)", "");
    return send(res, 200, { ok: true });
  }
  // --- Keamanan: batas diam, IP diblokir, sesi aktif ---
  if (p === "/api/security" && method === "GET") {
    const c = secConf();
    return send(res, 200, { idleMin: c.idleMin, idleChoices: IDLE_CHOICES, notifyBlock: c.notifyBlock, blockSteps: BLOCK_STEPS, blocked: blockList(), sessions: sessionList(req) });
  }
  if (p === "/api/security" && method === "PUT") {
    const d = loadData();
    d.settings.security = d.settings.security || {};
    const ch = [];
    if (body.idleMin !== undefined) {
      const v = parseInt(body.idleMin, 10);
      if (!IDLE_CHOICES.includes(v)) return send(res, 400, { error: "Pilihan batas diam tidak valid." });
      if (secConf(d).idleMin !== v) ch.push(`logout otomatis setelah diam ${fmtDur(v * 60e3)}`);
      d.settings.security.idleMin = v;
      IDLE_MS = v * 60e3;
    }
    if (body.notifyBlock !== undefined) {
      const v = body.notifyBlock !== false;
      if (secConf(d).notifyBlock !== v) ch.push(v ? "notifikasi blokir login aktif" : "notifikasi blokir login mati");
      d.settings.security.notifyBlock = v;
    }
    saveData(d);
    if (ch.length) logActivity(req, "Pengaturan keamanan diubah", ch.join(" · "));
    return send(res, 200, { ok: true });
  }
  if (p === "/api/security/unblock" && method === "POST") {
    const ip = String(body.ip || "");
    if (!loginFails.has(ip)) return send(res, 404, { error: "IP itu tidak sedang diblokir." });
    loginFails.delete(ip);
    blockSave();
    logActivity(req, "Blokir login dibuka", ip);
    return send(res, 200, { ok: true });
  }
  if (p === "/api/sessions/others" && method === "DELETE") {
    const n = sessionsDrop(req.sessKey);
    logActivity(req, "Sesi lain dikeluarkan", `${n} perangkat`);
    return send(res, 200, { ok: true, count: n });
  }
  const sm = p.match(/^\/api\/sessions\/([a-f0-9]{16})$/);
  if (sm && method === "DELETE") {
    if (req.sessKey && req.sessKey.startsWith(sm[1])) return send(res, 400, { error: "Ini sesi Anda sendiri. Pakai tombol Keluar." });
    const n = sessionsDrop(req.sessKey, sm[1]);
    if (!n) return send(res, 404, { error: "Sesi tidak ditemukan." });
    logActivity(req, "Sesi dikeluarkan", sm[1]);
    return send(res, 200, { ok: true });
  }
  if (p === "/api/settings" && method === "PUT") {
    const d = loadData();
    d.settings = d.settings || {};
    const logs = [];
    if (body.publicIp !== undefined) {
      const v = String(body.publicIp).trim().toLowerCase();
      if (v !== (d.settings.publicIp || "")) return send(res, 400, { error: "Alamat VPS hanya bisa diubah lewat Pengaturan → Umum → Pakai domain." });
      if (v !== (d.settings.publicIp || "")) logs.push(["Alamat VPS diubah", `${d.settings.publicIp || "(otomatis)"} → ${v || "(otomatis)"}`]);
      d.settings.publicIp = v;
    }
    if (body.genieUrl !== undefined) {
      const g = String(body.genieUrl || "").trim().replace(/\/+$/, "");
      if (g && !/^https?:\/\/[^\s/]+(:\d+)?(\/\S*)?$/i.test(g)) return send(res, 400, { error: "Alamat GenieACS harus diawali http:// atau https://, contoh http://acs.domain.com:3000" });
      if (g !== (d.settings.genieUrl || "")) logs.push(["Alamat GenieACS diubah", g || "(otomatis)"]);
      d.settings.genieUrl = g;
    }
    if (body.panelName !== undefined) {
      const n = String(body.panelName || "").trim().replace(/\s+/g, " ") || DEFAULT_BRAND;
      if (!/^[A-Za-z0-9][A-Za-z0-9 _-]{1,29}$/.test(n)) return send(res, 400, { error: "Nama panel 2-30 karakter: huruf, angka, spasi, tanda minus (-) atau garis bawah (_)." });
      const old = brandOf(d);
      if (n !== old) {
        const hist = [old].concat(d.settings.brandHistory || []).filter((x, i, a) => x && x !== n && a.indexOf(x) === i).slice(0, 10);
        d.settings.brandHistory = hist;
        d.settings.panelName = n;
        logs.push(["Nama panel diubah", `${old} → ${n}`]);
      }
    }
    if (body.useIpsec !== undefined && !!body.useIpsec !== !!d.settings.useIpsec) {
      logs.push(["IPsec " + (body.useIpsec ? "diaktifkan" : "dimatikan"), ""]);
      d.settings.useIpsec = !!body.useIpsec;
    }
    let fwChanged = false;
    if (body.interSite !== undefined && !!body.interSite !== !(d.settings.interSite === false)) {
      logs.push(["Akses antar router " + (body.interSite ? "diizinkan" : "dimatikan"), ""]);
      d.settings.interSite = !!body.interSite;
      fwChanged = true;
    }
    if (body.lang !== undefined && ["id", "en"].includes(body.lang) && body.lang !== (d.settings.lang || "")) {
      logs.push(["Bahasa diubah", body.lang === "en" ? "English" : "Indonesia"]);
      d.settings.lang = body.lang;
    }
    if (body.timezone !== undefined && TIMEZONES[body.timezone] && body.timezone !== tzName(d)) {
      logs.push(["Zona waktu diubah", TIMEZONES[body.timezone].label]);
      d.settings.timezone = body.timezone;
    }
    let tunnelChanged = false;
    if (body.tunnelNet !== undefined && String(body.tunnelNet).trim() !== tun(d).net) return send(res, 400, { error: "Jaringan VPN mengikuti rentang IP virtual. Ganti rentang IP virtual di Pengaturan → Jaringan." });
    let virtRemoved = null;
    if (body.virtual !== undefined) {
      const r = await setVirtual(d, body.virtual || {});
      if (r.error) return send(res, 400, { error: r.error });
      if (r.changed) {
        virtRemoved = r.removed;
        tunnelChanged = r.tunnelChanged;
        logs.push(["Rentang IP virtual diganti", `${r.from} → ${r.to} · jaringan VPN ${r.vpnTo}${r.stale ? ` · ${r.stale} router perlu pasang ulang script` : ""}`]);
      }
    }
    if (body.newPassword !== undefined) {
      if (!checkPassword(body.oldPassword || "", d.admin)) return send(res, 400, { error: "Password lama salah." });
      if (String(body.newPassword).length < 8) return send(res, 400, { error: "Password baru minimal 8 karakter." });
      d.admin = hashPassword(body.newPassword);
      const out = sessionsDrop(req.sessKey);
      logs.push(["Password admin diganti", out ? `${out} sesi lain dikeluarkan` : ""]);
      tgEvent(d, "password", `🔐 <b>PASSWORD ADMIN DIGANTI</b>\nDari IP <code>${escHtml(clientIp(req))}</code>${out ? ` · ${out} sesi lain dikeluarkan` : ""}`);
    }
    saveData(d);
    for (const [a, x] of logs) logActivity(req, a, x);
    if (tunnelChanged) {
      syncXl2tpd(d);
      await applyAll(d, virtRemoved || []);
      await restartXl2tpd();
      return send(res, 200, { ok: true, tunnelChanged: true });
    }
    if (virtRemoved) await applyAll(d, virtRemoved);
    else if (fwChanged) await applyFirewall(d);
    return send(res, 200, { ok: true });
  }

  return send(res, 404, { error: "Tidak ditemukan." });
}

// Permintaan dari halaman aplikasi yang dihitung sebagai aktivitas pengguna: membuka halaman atau aksi
// (POST/PUT/DELETE). Polling/XHR GET dari aplikasi tidak memperpanjang sesi, supaya tab aplikasi yang
// dibiarkan terbuka tidak menahan logout otomatis; aktivitas di dalam aplikasi dilaporkan skrip aktif.js.
function appActive(req) {
  if (!/^(GET|HEAD)$/.test(req.method)) return true;
  const m = String(req.headers["sec-fetch-mode"] || "");
  return m ? m === "navigate" : /text\/html/.test(String(req.headers.accept || ""));
}
// Skrip kecil yang disisipkan ke halaman aplikasi: melaporkan aktivitas (klik/ketik/gulir) ke panel dan
// memuat ulang halaman begitu sesi berakhir, sehingga aplikasi ikut logout bersama panel.
const APP_ACTIVITY_JS = `(function(){if(window.__gbkAktif)return;window.__gbkAktif=1;var last=Date.now();
["mousedown","keydown","touchstart","wheel","scroll"].forEach(function(e){addEventListener(e,function(){last=Date.now()},{passive:true,capture:true})});
function cek(){var idle=Math.floor((Date.now()-last)/1000);fetch("/__gerbangku/aktif",{method:"POST",credentials:"same-origin",headers:{"X-Idle":String(idle)},cache:"no-store"}).then(function(r){if(r.status===401)location.reload()}).catch(function(){})}
setInterval(cek,60000);document.addEventListener("visibilitychange",function(){if(!document.hidden)cek()})})();`;
function appSpecial(req, res, url) {
  if (url.pathname === "/__gerbangku/aktif.js") {
    res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8", "Cache-Control": "public, max-age=3600", "X-Content-Type-Options": "nosniff" });
    res.end(APP_ACTIVITY_JS);
    return true;
  }
  if (url.pathname === "/__gerbangku/aktif" && req.method === "POST") {
    if (!authed(req)) send(res, 401, { error: "Sesi berakhir." });
    else { const r = sessions.get(req.sessKey); send(res, 200, { remainMs: Math.max(0, IDLE_MS - (Date.now() - r.last)) }); }
    return true;
  }
  return false;
}
async function appHandler(req, res) {
  try {
    const url = new URL(req.url, "http://localhost");
    if (gwHostRoute(req, res)) return;
    if (url.pathname.startsWith("/__gerbangku/aktif") && appSpecial(req, res, url)) return;
    const host = reqHost(req);
    const hp = proxyHostApp(host);
    if (hp) {
      // Masuk dengan tiket dari panel utama: buat sesi untuk subdomain ini
      if (url.pathname === "/__gerbangku/masuk") {
        const nx = String(url.searchParams.get("next") || "/");
        const par = appTicketUse(String(url.searchParams.get("t") || ""), host);
        if (!par) return send(res, 403, "Tiket tidak berlaku. Buka aplikasi lagi dari panel.");
        const tok = newSession(req, par);
        res.writeHead(302, { Location: nx.startsWith("/") && !nx.startsWith("//") ? nx : "/", "Set-Cookie": `gerbangku=${tok}; ${cookieFlags(req)}; Max-Age=${30 * 86400}`, "Cache-Control": "no-store" });
        return res.end();
      }
      const ok = authed(req, !appActive(req));
      if (appGateOn(hp.id) && !ok && !appPublic(hp.id, url.pathname)) {
        const d = loadData();
        const main = panelPublicUrl(settings(d), d);
        const html = req.method === "GET" && /text\/html/.test(String(req.headers.accept || ""));
        if (!html || !main) return send(res, 401, { error: "Login panel dulu." });
        res.writeHead(302, { Location: main.replace(/\/$/, "") + "/?next=" + encodeURIComponent(`${req.socket.encrypted ? "https" : "http"}://${req.headers.host}${req.url}`), "Cache-Control": "no-store" });
        return res.end();
      }
      return proxyRequest(req, res, hp.port, "", ok ? "admin" : "", hp.id);
    }
    const ap = proxyPathTarget(url.pathname);
    if (ap) {
      const ok = authed(req, !appActive(req));
      if (appGateOn(ap.id) && !ok && !appPublic(ap.id, url.pathname.slice(ap.path.length) || "/")) return appLoginRedirect(req, res, req.url);
      return proxyRequest(req, res, ap.port, ap.path, ok ? "admin" : "", ap.id);
    }
    if (url.pathname.startsWith("/api/")) return await handleApi(req, res, url);
    if (url.pathname === "/" || url.pathname === "/index.html") {
      const h = {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
      };
      if (req.socket.encrypted) h["Strict-Transport-Security"] = "max-age=86400";
      res.writeHead(200, h);
      return res.end(indexHtml());
    }
    send(res, 404, "Tidak ditemukan");
  } catch (e) {
    console.error(e);
    send(res, 500, { error: "Terjadi kesalahan di server: " + e.message });
  }
}
const httpServer = http.createServer(appHandler);

if (process.argv[2] === "--set-password") {
  const pw = process.argv[3] || "";
  if (pw.length < 8) {
    console.error("Password minimal 8 karakter.");
    process.exit(1);
  }
  const d = loadData();
  d.admin = hashPassword(pw);
  saveData(d);
  console.log("Password admin disimpan.");
  process.exit(0);
} else {
  // Sinkronkan berkas saat panel dinyalakan
  (async () => {
    const d = loadData();
    if (!d.admin) console.log("Password admin belum dibuat: buka panel di browser untuk wizard pemasangan awal.");
    // Router dari versi lama dianggap sudah terpasang (bukan "menunggu pemasangan")
    if (!d.v2) {
      for (const s of d.sites || []) if (s.installedAt === undefined) s.installedAt = s.createdAt || new Date().toISOString();
      d.v2 = true;
      saveData(d);
    }
    // 0.2.0: rentang IP virtual dari pilihan, WireGuard memakai jaringan VPN yang sama dengan L2TP
    if (!d.v3) {
      d.settings = d.settings || {};
      d.sites = d.sites || [];
      if (!d.settings.virtual) {
        // Rentang bawaan, atau pilihan pertama yang tidak bentrok dengan jaringan VPS / LAN router
        const nets = await vpsNets();
        for (const size of [32, 64, 128, 254]) {
          const b = VIRTUAL_CHOICES.find((x) => !vCheck(d, x, size, nets).error);
          if (b) {
            d.settings.virtual = { base: b, size };
            break;
          }
        }
        const V = vcfg(d);
        delete d.settings.virtual;
        const map = vRemap(d, { range: V.range, size: V.size }) || vRemap(d, { range: vRange(V.base, 254), size: 254 });
        if (map) {
          if (!vRemap(d, { range: V.range, size: V.size })) d.settings.virtual = { base: V.base, size: 254 };
          for (const s of d.sites) {
            if (map[s.id] && map[s.id] !== s.virtualSubnet) {
              s.virtualSubnet = map[s.id];
              if (s.installedAt) s.netStale = true;
            }
          }
        }
        d.settings.virtual = d.settings.virtual || { base: V.base, size: V.size };
      }
      for (const s of d.sites) {
        if (isWg(s) && s.wgIp && s.wgIp !== s.tunnelIp) {
          s.wgIp = s.tunnelIp;
          s.wgStale = true;
        }
        if (s.installedAt && !s.netStale) s.netStale = true; // script MikroTik berubah (nama interface, NETMAP)
      }
      if (d.settings.wg) {
        delete d.settings.wg.subnet;
        delete d.settings.wg.vpsIp;
      }
      d.v3 = true;
      saveData(d);
    }
    // 0.4.0: jaringan VPN diambil dari akhir blok IP virtual; rentang harus dimulai dari awal blok
    if (!d.v4) {
      d.settings = d.settings || {};
      const oldT = tunnelCfg(d.settings.tunnelNet || DEFAULT_TUNNEL_NET);
      const nets = await vpsNets();
      const V = vcfg(d);
      if (vCheck(d, V.base, V.size, nets).error) {
        let pick = null;
        for (const size of [V.size, 32, 64, 128, 254]) {
          const b = VIRTUAL_CHOICES.find((x) => !vCheck(d, x, size, nets).error);
          if (b) {
            pick = { base: b, size };
            break;
          }
        }
        if (pick) {
          const map = vRemap(d, { range: vRange(pick.base, pick.size), size: pick.size }) || {};
          for (const s of d.sites) {
            if (map[s.id] && map[s.id] !== s.virtualSubnet) {
              s.virtualSubnet = map[s.id];
              if (s.installedAt) s.netStale = true;
            }
          }
          d.settings.virtual = pick;
        }
      }
      delete d.settings.tunnelNet;
      const nt = tun(d);
      if (nt.net !== oldT.net) remapTunnel(d, oldT, nt);
      d.v4 = true;
      saveData(d);
    }
    let keys = false;
    for (const st of d.sites || []) if (ensureJoinKey(st)) keys = true;
    const m1 = genieMigrate(d);
    const m2 = addonsMigrate(d);
    if (m1 || m2 || keys) saveData(d);
    const gs = await genieSync(d);
    if (gs.changed) console.log("Rentang patch GenieACS disesuaikan dengan IP virtual di panel");
    const cf = d.settings && d.settings.cloudflare;
    if (cf && cf.https) {
      try {
        await httpsEnable(cf.domain);
        console.log(`HTTPS aktif untuk ${cf.domain}`);
      } catch (e) {
        console.error("HTTPS tidak bisa diaktifkan, panel tetap http:", e.message);
      }
    }
    try {
      if (syncXl2tpd(d)) {
        console.log("xl2tpd.conf disesuaikan dengan jaringan VPN panel, restart xl2tpd");
        await restartXl2tpd();
      }
      await applyAll(d);
    } catch (e) {
      console.error("Gagal sinkron awal:", e.message);
    }
    try {
      await wgEnsureCore();
    } catch (e) {
      console.error("WireGuard belum siap:", e.message);
    }
    setTimeout(monitorTick, Math.min(5000, TICK_MS));
    setInterval(monitorTick, TICK_MS);
  })();
  setInterval(async () => {
    // Pasang ulang aturan firewall panel jika terhapus (mis. iptables dimuat ulang saat boot)
    try {
      const chk = await ipt(["-t", "nat", "-C", "PREROUTING", "-j", "GERBANGKU_PRE"]);
      const chk2 = await ipt(["-C", "FORWARD", "-j", "GERBANGKU_FWD"]);
      if (chk.code !== 0 || chk2.code !== 0) {
        console.log("Aturan firewall panel hilang, memasang ulang");
        await applyFirewall(loadData());
      }
    } catch (e) {
      console.error("Cek firewall gagal:", e.message);
    }
    // Proses Cloudflare yang ditinggal lebih dari 10 menit dibatalkan
    if (CF_JOB && !CF_JOB.done && Date.now() - CF_JOB.created > 10 * 60 * 1000) {
      await (CF_JOB.kind === "sub" ? cfRollbackSub(CF_JOB) : cfRollback(CF_JOB));
      logActivity(null, "Cloudflare dibatalkan", `${CF_JOB.domain}: proses ditinggal lebih dari 10 menit`);
    }
  }, 60 * 1000);
  setInterval(certReloadCheck, 3600 * 1000);
  setInterval(() => sseSend("health"), 15 * 1000);
  setTimeout(() => { realPublicIp().then(vpsDomainTick).catch(() => {}); }, 3 * 1000);
  setInterval(vpsDomainTick, 30 * 60 * 1000);
  setTimeout(healthTick, 90 * 1000);
  setInterval(healthTick, 60 * 1000);
  setTimeout(() => checkUpdates().catch(() => {}), 2 * 60 * 1000);
  setInterval(() => checkUpdates().catch(() => {}), 12 * 3600 * 1000);
  needrestartGuard();
  jobRestore();
  httpServer.on("upgrade", onUpgrade);
  const front = net.createServer(frontHandler);
  front.listen(PORT, HOST, () => console.log(`Gerbangku berjalan di port ${PORT}`));
  if (stdWanted(loadData())) {
    stdPortsStart().then((r) => {
      if (r.error) {
        STD_ERR = r.error;
        logActivity(null, "Port standar gagal", r.error + ". Panel tetap di port " + PORT);
        console.error("Port standar tidak bisa dipakai:", r.error, "- panel tetap di port", PORT);
      } else console.log(`Panel juga berjalan di port ${STD_PORTS.http} dan ${STD_PORTS.https}`);
    });
  }
}
