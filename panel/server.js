"use strict";
// Gerbangku Lite: VPN hub L2TP (tanpa IPsec) + port forward untuk banyak MikroTik.
// Tanpa dependensi npm: cukup Node.js 18+.
//
// Variabel lingkungan:
//   GERBANGKU_PORT     port panel (bawaan 8088)
//   GERBANGKU_FSROOT   awalan path /opt dan /etc, untuk uji lokal (mis. D:\Dev\gerbangku-data)
//   GERBANGKU_DRYRUN   "1" = perintah sistem (iptables, systemctl, ...) hanya dicatat, tidak dijalankan.
//                      Otomatis aktif bila bukan Linux.
//   GERBANGKU_DEV      "1" = index.html dibaca ulang setiap request
//   GERBANGKU_DEMO     "1" = isi data contoh (router, port forward, log) dan pura-pura router tersambung.
//                      Hanya untuk melihat tampilan; otomatis memakai mode uji.

const http = require("http");
const https = require("https");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const net = require("net");
const os = require("os");
const dns = require("dns");
const { execFile } = require("child_process");

const VERSION = "1.0.0";
const PORT = parseInt(process.env.GERBANGKU_PORT || "8088", 10);
const ROOT = process.env.GERBANGKU_FSROOT || "";
const DEMO = process.env.GERBANGKU_DEMO === "1";
const DRY = DEMO || process.platform !== "linux" || process.env.GERBANGKU_DRYRUN === "1";
const DEV = process.env.GERBANGKU_DEV === "1";

const DATA_DIR = ROOT + "/opt/gerbangku-lite";
const DATA_FILE = DATA_DIR + "/data.json";
const CHAP_FILE = ROOT + "/etc/ppp/chap-secrets";
const CADDY_FILE = ROOT + "/etc/caddy/Caddyfile";
// Tiap aplikasi menulis situsnya sendiri di /etc/caddy/sites/*.caddy, sehingga Caddy bisa dipakai
// bersama aplikasi lain di VPS yang sama (mis. NOC Monitoring).
const CADDY_DIR = ROOT + "/etc/caddy/sites";
const CADDY_SITE = CADDY_DIR + "/gerbangku-lite.caddy";
const RUN_DIR = ROOT + "/var/run";
const INDEX_FILE = path.join(__dirname, "public", "index.html");
const ASSET_DIR = path.join(__dirname, "public", "assets");
const ASSET_TYPES = { ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".woff2": "font/woff2", ".svg": "image/svg+xml", ".txt": "text/plain; charset=utf-8" };

// Jaringan VPN: VPS = .1, router mendapat IP tetap .10 sampai .250
// Jaringan VPN /24: VPS = .1, router .10 sampai .250. Bawaan 10.11.255.0/24, bisa diganti di Pengaturan → Umum.
const VPN_DEFAULT = "10.11.255.";
const vpnPrefix = () => (D && D.settings && D.settings.vpnNet) || VPN_DEFAULT;
const vpnLocal = () => vpnPrefix() + "1";
const XL2TPD_CONF = ROOT + "/etc/xl2tpd/xl2tpd.conf";
const VPN_FIRST = 10;
const VPN_LAST = 250;

const MT_IFACE = "gerbangku";          // nama interface l2tp-client di MikroTik
const MT_TAG = "gerbangku";            // komentar semua aturan di MikroTik
const CH_PRE = "GKL_PRE", CH_POST = "GKL_POST", CH_FWD = "GKL_FWD", CH_MSS = "GKL_MSS";
// MTU tunnel L2TP 1400 (options.xl2tpd) -> MSS TCP maksimal 1400 - 40
const TUNNEL_MSS = 1360;
const RESERVED_PORTS = new Set([22, 25, 53, 80, 443, 1701, 2019, PORT]);
const AUTO_PORT_MIN = 20000, AUTO_PORT_MAX = 29999;
const POLL_MS = 20000;
const OFFLINE_AFTER = 2;               // berapa kali cek berturut-turut tidak ada sebelum dianggap terputus

// ---------------------------------------------------------------- data

let D = null;

function defaultData() {
  return {
    version: 1,
    admin: null,
    settings: { vpsDomain: "", domain: "", telegram: { enabled: false, token: "", chatId: "" } },
    routers: [],
    log: [],
  };
}

function loadData() {
  try {
    D = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
  } catch (e) {
    if (e.code !== "ENOENT") console.error("data.json rusak, memakai data kosong:", e.message);
    D = defaultData();
  }
  const def = defaultData();
  D.settings = Object.assign(def.settings, D.settings || {});
  D.settings.telegram = Object.assign(def.settings.telegram, D.settings.telegram || {});
  delete D.settings.publicHost;
  D.routers = Array.isArray(D.routers) ? D.routers : [];
  D.log = Array.isArray(D.log) ? D.log : [];
  for (const r of D.routers) r.forwards = Array.isArray(r.forwards) ? r.forwards : [];
}

function saveData() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = DATA_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(D, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, DATA_FILE);
}

// Log aktivitas: disimpan 90 hari terakhir, paling banyak 2000 kejadian.
// c = kategori: "router" (tersambung/terputus), "keamanan" (login, blokir, password), "perubahan".
const LOG_KEEP_DAYS = 90, LOG_MAX = 2000;
function addLog(msg, c = "perubahan") {
  D.log.unshift({ t: Date.now(), msg, c });
  pruneLog();
  console.log(new Date().toISOString(), msg);
}
function pruneLog() {
  const min = Date.now() - LOG_KEEP_DAYS * DAY_MS;
  while (D.log.length && (D.log.length > LOG_MAX || D.log[D.log.length - 1].t < min)) D.log.pop();
}
// kategori untuk catatan lama yang belum punya kategori
function logCat(l) {
  if (l.c) return l.c;
  if (/ (terputus|tersambung)( |$)/.test(l.msg)) return "router";
  if (/login|blokir|diblokir|password|fail2ban|ssh/i.test(l.msg)) return "keamanan";
  return "perubahan";
}

const newId = () => crypto.randomBytes(6).toString("hex");

function randomPassword(n = 16) {
  const abc = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
  const b = crypto.randomBytes(n);
  let s = "";
  for (let i = 0; i < n; i++) s += abc[b[i] % abc.length];
  return s;
}

// ---------------------------------------------------------------- perintah sistem

function run(cmd, args, opt = {}) {
  if (DRY) {
    if (!opt.quiet) console.log("[uji] " + cmd + " " + args.join(" "));
    return Promise.resolve({ ok: !opt.dryFail, code: 0, out: "", err: "" });
  }
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: opt.timeout || 20000, maxBuffer: 4 << 20 }, (err, out, stderr) => {
      resolve({ ok: !err, code: err ? (typeof err.code === "number" ? err.code : 1) : 0, out: String(out || ""), err: String(stderr || (err && err.message) || "") });
    });
  });
}

// Semua perubahan iptables/chap-secrets dijalankan berurutan
let queue = Promise.resolve();
function serial(fn) {
  const p = queue.then(fn, fn);
  queue = p.catch(() => {});
  return p;
}

// ---------------------------------------------------------------- L2TP

function writeChapSecrets() {
  const lines = [
    "# Ditulis Gerbangku Lite. Jangan diedit manual: perubahan akan ditimpa panel.",
    "# client\tserver\tsecret\tIP",
  ];
  for (const r of D.routers) lines.push(`"${loginOf(r)}"\tl2tpd\t"${chapq(r.password)}"\t${r.ip}`);
  fs.mkdirSync(path.dirname(CHAP_FILE), { recursive: true });
  fs.writeFileSync(CHAP_FILE, lines.join("\n") + "\n", { mode: 0o600 });
}

// Sesi ppp aktif: { "10.11.255.10": "ppp0", ... }
async function pppPeers() {
  if (DEMO) {
    const out = {};
    D.routers.forEach((r, i) => { if (r.demo && r.demo.online) out[r.ip] = "ppp" + i; });
    return out;
  }
  const r = await run("ip", ["-o", "-4", "addr", "show"], { quiet: true });
  const out = {};
  for (const line of r.out.split("\n")) {
    const m = line.match(/^\d+:\s+(ppp\d+)\s+inet\s+[\d.]+\s+peer\s+([\d.]+)\/32/);
    if (m) out[m[2]] = m[1];
  }
  return out;
}

// IP publik asal koneksi router (IP ISP router).
// 1) argumen "ipparam" pppd (bila xl2tpd mengirimnya)
// 2) log xl2tpd "Call established with <IP>, PID: <pid pppd>" dicocokkan dengan PID sesi
const PID_IP = new Map();
const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
function pppPid0(iface) {
  for (const dir of [RUN_DIR, ROOT + "/run"]) {
    try { const n = parseInt(fs.readFileSync(`${dir}/${iface}.pid`, "utf8"), 10); if (n) return n; } catch (e) { /* coba berikutnya */ }
  }
  return 0;
}
function pppRemoteIp(iface) {
  if (DEMO) { const r = D.routers[parseInt(iface.slice(3), 10)]; return (r && r.demo && r.demo.remoteIp) || ""; }
  const pid = pppPid0(iface);
  if (!pid) return "";
  try {
    const argv = fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0");
    const i = argv.indexOf("ipparam");
    if (i >= 0 && IPV4_RE.test(argv[i + 1] || "")) return argv[i + 1];
  } catch (e) { /* proses sudah selesai */ }
  return PID_IP.get(pid) || "";
}
async function refreshPidIp() {
  if (DEMO || DRY) return;
  const r = await run("journalctl", ["-q", "--no-pager", "-o", "cat", "-t", "xl2tpd", "-n", "3000"], { quiet: true });
  if (!r.ok) return;
  for (const line of r.out.split("\n")) {
    const m = line.match(/Call established with ([\d.]+)[^\n]*?PID:?\s*(\d+)/i);
    if (m && IPV4_RE.test(m[1])) PID_IP.set(Number(m[2]), m[1]);
  }
  if (PID_IP.size > 2000) for (const k of [...PID_IP.keys()].slice(0, PID_IP.size - 1000)) PID_IP.delete(k);
}

// Putuskan sesi router (setelah dihapus atau ganti password)
async function kickRouter(ip) {
  if (DRY) { console.log("[uji] putuskan sesi " + ip); return; }
  const peers = await pppPeers();
  const iface = peers[ip];
  if (!iface) return;
  try {
    const pid = parseInt(fs.readFileSync(`${RUN_DIR}/${iface}.pid`, "utf8"), 10);
    if (pid > 1) process.kill(pid, "SIGTERM");
  } catch (e) { /* sesi sudah putus */ }
}

// akun L2TP: username boleh berbeda dari nama router (bawaan = nama router)
const loginOf = (r) => r.user || r.name;
// password VPN: hanya huruf dan angka, maksimal 64 karakter
const PASS_RE = /^[A-Za-z0-9]{1,64}$/;
const PASS_ERR = "Password VPN hanya boleh huruf dan angka, maksimal 64 karakter";
// chap-secrets (pppd): di dalam tanda kutip, \ dan " ditulis dengan garis miring terbalik
const chapq = (s) => String(s).replace(/[\\"]/g, (c) => "\\" + c);
const USER_ERR = "Username VPN 2-31 karakter: huruf, angka, titik, - atau _ (tanpa spasi)";
function checkUser(user, exceptId) {
  if (!NAME_RE.test(user)) return USER_ERR;
  if (D.routers.some((r) => r.id !== exceptId && loginOf(r) === user)) return "Username VPN sudah dipakai router lain";
  return "";
}
// IP VPN manual: boleh ditulis lengkap (10.11.255.25) atau angka akhirnya saja (25)
function parseRouterIp(v, exceptId) {
  const t = String(v == null ? "" : v).trim();
  if (!t) return { ip: "" };
  const last = /^\d{1,3}$/.test(t) ? t : t.startsWith(vpnPrefix()) ? t.slice(vpnPrefix().length) : null;
  if (last == null || !/^\d{1,3}$/.test(last)) return { error: `IP VPN harus di jaringan ${vpnPrefix()}0/24` };
  const n = Number(last);
  if (n < 2 || n > 254) return { error: `IP VPN harus antara ${vpnPrefix()}2 dan ${vpnPrefix()}254 (${vpnLocal()} dipakai VPS)` };
  const ip = vpnPrefix() + n;
  const other = D.routers.find((r) => r.id !== exceptId && r.ip === ip);
  if (other) return { error: `IP ${ip} sudah dipakai router ${other.name}` };
  return { ip };
}

function nextVpnIp() {
  const used = new Set(D.routers.map((r) => r.ip));
  for (let i = VPN_FIRST; i <= VPN_LAST; i++) if (!used.has(vpnPrefix() + i)) return vpnPrefix() + i;
  return "";
}

// ---------------------------------------------------------------- port forward (iptables)

// Port TCP/UDP yang sedang dipakai program lain di VPS ini (mis. NOC Monitoring), dibaca dari /proc.
// Port forward tidak boleh memakainya karena DNAT akan "mencuri" koneksi ke program itu.
function listeningPorts() {
  const out = new Set();
  if (DRY) return out;
  for (const [file, want] of [["tcp", "0A"], ["tcp6", "0A"], ["udp", "07"], ["udp6", "07"]]) {
    let txt = "";
    try { txt = fs.readFileSync("/proc/net/" + file, "utf8"); } catch (e) { continue; }
    for (const line of txt.split("\n").slice(1)) {
      const c = line.trim().split(/\s+/);
      if (c.length > 3 && c[3] === want) out.add(parseInt(c[1].split(":").pop(), 16));
    }
  }
  return out;
}

const protosOf = (f) => (f.proto === "both" ? ["tcp", "udp"] : [f.proto]);

async function ipt(args) {
  const r = await run("iptables", ["-w", "5"].concat(args), { quiet: true });
  if (DRY) console.log("[uji] iptables " + args.join(" "));
  return r;
}

async function ensureChain(table, chain, parent, pos) {
  await ipt(["-t", table, "-N", chain]);              // gagal bila sudah ada: tidak apa-apa
  await ipt(["-t", table, "-F", chain]);
  const chk = await ipt(["-t", table, "-C", parent, "-j", chain]);
  if (!chk.ok || DRY) await ipt(["-t", table, "-I", parent, String(pos), "-j", chain]);
}

function applyFirewall() {
  return serial(async () => {
    await ensureChain("nat", CH_PRE, "PREROUTING", 1);
    await ensureChain("nat", CH_POST, "POSTROUTING", 1);
    await ensureChain("filter", CH_FWD, "FORWARD", 1);
    // Sesuaikan ukuran paket TCP (MSS) yang lewat tunnel: paket 1500 byte dari internet tidak muat
    // di L2TP (MTU 1400), gejalanya ping lancar tapi Winbox/WebFig lambat atau macet.
    await ensureChain("mangle", CH_MSS, "FORWARD", 1);
    for (const dir of ["-o", "-i"]) {
      await ipt(["-t", "mangle", "-A", CH_MSS, dir, "ppp+", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-m", "tcpmss", "--mss", `${TUNNEL_MSS + 1}:65535`, "-j", "TCPMSS", "--set-mss", String(TUNNEL_MSS)]);
    }
    await ipt(["-A", CH_FWD, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"]);
    let n = 0;
    for (const r of D.routers) {
      for (const f of r.forwards) {
        if (f.enabled === false) continue;
        const c = ["-m", "comment", "--comment", `gkl ${r.name} ${f.publicPort}`];
        for (const p of protosOf(f)) {
          const dport = String(f.targetPort);
          // IP publik VPS:port publik -> IP VPN router:port layanan MikroTik (mis. 8291 Winbox).
          // MikroTik tidak perlu aturan NAT apa pun.
          await ipt(["-t", "nat", "-A", CH_PRE, "-p", p, "-m", "addrtype", "--dst-type", "LOCAL", "--dport", String(f.publicPort), "-j", "DNAT", "--to-destination", `${r.ip}:${dport}`].concat(c));
          // Sumber diganti IP VPS agar balasan kembali lewat VPN, bukan lewat internet router
          await ipt(["-t", "nat", "-A", CH_POST, "-p", p, "-d", r.ip, "--dport", dport, "-j", "MASQUERADE"].concat(c));
          await ipt(["-A", CH_FWD, "-p", p, "-d", r.ip, "--dport", dport, "-j", "ACCEPT"].concat(c));
          n++;
        }
      }
    }
    return n;
  });
}

function applyL2tp() {
  return serial(async () => { writeChapSecrets(); });
}

// ---------------------------------------------------------------- domain + HTTPS (Caddy)

const CADDY_IMPORT = "import /etc/caddy/sites/*.caddy";

// Caddyfile utama hanya berisi import ke /etc/caddy/sites. Format lama (situs Gerbangku langsung di
// Caddyfile) atau Caddyfile bawaan paket diganti; Caddyfile buatan sendiri cukup ditambah baris import.
function ensureCaddyMain() {
  fs.mkdirSync(CADDY_DIR, { recursive: true });
  let cur = "";
  try { cur = fs.readFileSync(CADDY_FILE, "utf8"); } catch (e) { /* belum ada */ }
  if (cur.split("\n").some((l) => l.trim() === CADDY_IMPORT)) return;
  if (!cur.trim() || cur.includes("Gerbangku Lite") || /^:80\s*\{/m.test(cur)) {
    fs.writeFileSync(CADDY_FILE, "# Situs tiap aplikasi ada di /etc/caddy/sites (Gerbangku Lite, NOC Monitoring, ...)\n" + CADDY_IMPORT + "\n");
  } else {
    fs.appendFileSync(CADDY_FILE, "\n" + CADDY_IMPORT + "\n");
  }
}

function otherCaddySites() {
  try { return fs.readdirSync(CADDY_DIR).filter((f) => f.endsWith(".caddy") && path.join(CADDY_DIR, f) !== CADDY_SITE).length; }
  catch (e) { return 0; }
}

async function applyDomain(domain) {
  ensureCaddyMain();
  if (domain) {
    fs.writeFileSync(CADDY_SITE, `# Ditulis Gerbangku Lite\n${domain} {\n\tencode zstd gzip\n\treverse_proxy 127.0.0.1:${PORT}\n}\n`);
    await run("systemctl", ["enable", "caddy"]);
    // reload agar situs aplikasi lain di Caddy yang sama tidak ikut terputus
    const r = await run("systemctl", ["reload-or-restart", "caddy"], { timeout: 30000 });
    if (!r.ok) return { ok: false, error: "Caddy gagal dijalankan: " + (r.err.trim() || "lihat journalctl -u caddy") };
  } else {
    try { fs.unlinkSync(CADDY_SITE); } catch (e) { /* memang tidak ada */ }
    // Caddy hanya dimatikan bila tidak ada aplikasi lain yang memakainya
    if (otherCaddySites()) await run("systemctl", ["reload-or-restart", "caddy"], { timeout: 30000 });
    else await run("systemctl", ["disable", "--now", "caddy"]);
  }
  return { ok: true };
}

// ---------------------------------------------------------------- IP publik VPS

let detectedIp = "";

function httpGetText(url, ms = 5000) {
  return new Promise((resolve) => {
    const req = https.get(url, { timeout: ms }, (res) => {
      let s = "";
      res.on("data", (c) => { s += c; if (s.length > 1000) req.destroy(); });
      res.on("end", () => resolve(res.statusCode === 200 ? s.trim() : ""));
    });
    req.on("timeout", () => req.destroy());
    req.on("error", () => resolve(""));
  });
}

async function detectPublicIp() {
  if (DEMO) { detectedIp = "203.0.113.10"; return; }
  if (DRY) { detectedIp = ""; return; }
  const ip = await httpGetText("https://api.ipify.org");
  if (net.isIPv4(ip)) { detectedIp = ip; return; }
  const r = await run("ip", ["-4", "route", "get", "1.1.1.1"], { quiet: true });
  const m = r.out.match(/\bsrc\s+([\d.]+)/);
  if (m) detectedIp = m[1];
}

// Alamat VPS untuk MikroTik dan port forward: Domain VPS bila diisi, selain itu IP publik terdeteksi.
// (Domain panel terpisah, hanya untuk membuka panel lewat HTTPS.)
const vpsHost = () => D.settings.vpsDomain || detectedIp;

// ---------------------------------------------------------------- Telegram

function telegramSend(text, tg = D.settings.telegram) {
  return new Promise((resolve) => {
    if (!tg.token || !tg.chatId) return resolve({ ok: false, error: "Token bot atau chat ID belum diisi" });
    const body = JSON.stringify({ chat_id: tg.chatId, text, disable_web_page_preview: true });
    const req = https.request({
      host: "api.telegram.org", path: `/bot${tg.token}/sendMessage`, method: "POST", timeout: 10000,
      headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) },
    }, (res) => {
      let s = "";
      res.on("data", (c) => { s += c; });
      res.on("end", () => {
        let j = {};
        try { j = JSON.parse(s); } catch (e) { /* bukan JSON */ }
        resolve(j.ok ? { ok: true } : { ok: false, error: j.description || "Telegram menolak (HTTP " + res.statusCode + ")" });
      });
    });
    req.on("timeout", () => req.destroy(new Error("waktu habis")));
    req.on("error", (e) => resolve({ ok: false, error: "Tidak bisa menghubungi Telegram: " + e.message }));
    req.end(body);
  });
}

// Jenis notifikasi Telegram yang bisa dinyalakan/dimatikan sendiri-sendiri
const TG_EVENTS = { down: true, up: true, f2b: true, panelBan: true, login: false, changes: false };
function tgEvents() { return Object.assign({}, TG_EVENTS, D.settings.telegram.events || {}); }

let QUIET_UNTIL = 0;
function notify(text, kind) {
  if ((kind === "down" || kind === "up") && Date.now() < QUIET_UNTIL) return;
  const tg = D.settings.telegram;
  if (!tg.enabled || (kind && !tgEvents()[kind])) return;
  const where = vpsHost() ? ` (${vpsHost()})` : "";
  telegramSend(`Gerbangku${where}\n${text}`).then((r) => { if (!r.ok) console.error("Telegram:", r.error); });
}
// Catat di log dan kirim sebagai notifikasi "Perubahan"
function change(msg, c) { addLog(msg, c); notify(`✏️ ${msg}`, "changes"); }

// ---------------------------------------------------------------- status router

// id router -> { online, since, misses, iface, remoteIp, known }
const STATUS = new Map();
const DAY_MS = 86400000;
const KEEP_MS = 90 * DAY_MS;   // riwayat putus disimpan 90 hari

// Riwayat uptime per router: firstUp = pertama kali tersambung, outages = [{ s: mulai, e: selesai (0 = masih putus) }]
function hist(r) {
  if (!r.hist) r.hist = { firstUp: 0, outages: [] };
  return r.hist;
}
function openOutage(r) {
  const o = hist(r).outages;
  const last = o[o.length - 1];
  return last && !last.e ? last : null;
}
function fmtDur(ms) {
  const m = Math.max(1, Math.round(ms / 60000));
  if (m < 60) return m + " menit";
  const h = Math.floor(m / 60);
  if (h < 24) return h + " jam" + (m % 60 ? " " + (m % 60) + " menit" : "");
  return Math.floor(h / 24) + " hari " + (h % 24) + " jam";
}
function markDown(r, start) {
  const h = hist(r);
  h.outages.push({ s: start, e: 0 });
  const cut = Date.now() - KEEP_MS;
  h.outages = h.outages.filter((o) => !o.e || o.e > cut);
  addLog(`${r.name} terputus`, "router");
  notify(`⚠️ ${r.name} terputus`, "down");
}

// ---------------------------------------------------------------- pemakaian data lewat VPN
// Linux menghitung byte per interface ppp. Tiap 20 detik selisihnya ditambahkan ke
// router pada tanggal hari itu: days["2026-12-12"] = [dari router, ke router] (byte).
// Sesi dikenali dari PID pppd, jadi sesi baru (counter mulai 0) tidak terhitung minus.
const USAGE_KEEP_DAYS = 400;
let usageDirty = false;
const dayKey = (t = Date.now()) => { const d = new Date(t); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`; };
function usage(r) {
  if (!r.usage || typeof r.usage !== "object") r.usage = { days: {}, cur: null };
  if (!r.usage.days) r.usage.days = {};
  return r.usage;
}
function addUsage(r, rx, tx, t) {
  if (!(rx > 0) && !(tx > 0)) return;
  const d = usage(r).days, k = dayKey(t);
  const v = d[k] || (d[k] = [0, 0]);
  v[0] += Math.max(0, rx); v[1] += Math.max(0, tx);
  usageDirty = true;
}
function pppPid(iface) {
  try { return parseInt(fs.readFileSync(`${RUN_DIR}/${iface}.pid`, "utf8"), 10) || 0; } catch (e) { return 0; }
}
function trackUsage(r, iface) {
  if (DEMO) {
    // contoh: lalu lintas kecil acak selama tersambung
    const big = Math.random() < 0.08;
    addUsage(r, Math.round(Math.random() * (big ? 6e6 : 3e5)), Math.round(Math.random() * (big ? 2.5e7 : 9e5)));
    return;
  }
  let rx, tx;
  try {
    const b = `/sys/class/net/${iface}/statistics/`;
    rx = Number(fs.readFileSync(b + "rx_bytes", "utf8")); tx = Number(fs.readFileSync(b + "tx_bytes", "utf8"));
  } catch (e) { return; }
  const u = usage(r), pid = pppPid(iface), p = u.cur;
  if (p && p.iface === iface && p.pid === pid && rx >= p.rx && tx >= p.tx) addUsage(r, rx - p.rx, tx - p.tx);
  else addUsage(r, rx, tx);   // sesi baru: seluruh counter adalah pemakaian sesi ini
  u.cur = { iface, pid, rx, tx };
}
function pruneUsage() {
  const min = dayKey(Date.now() - USAGE_KEEP_DAYS * DAY_MS);
  for (const r of D.routers) {
    const d = usage(r).days;
    for (const k of Object.keys(d)) if (k < min) { delete d[k]; usageDirty = true; }
  }
  const sd = (D.secStats && D.secStats.days) || {};
  for (const k of Object.keys(sd)) if (k < min) { delete sd[k]; usageDirty = true; }
}
// ringkasan untuk tampilan: 30 hari terakhir per hari + total bulan ini dan bulan lalu
function usageView(r) {
  const d = usage(r).days, now = new Date();
  const days = [];
  for (let i = 29; i >= 0; i--) { const k = dayKey(Date.now() - i * DAY_MS); days.push([k, ...(d[k] || [0, 0])]); }
  const ym = (y, m) => `${y}-${String(m + 1).padStart(2, "0")}`;
  const thisM = ym(now.getFullYear(), now.getMonth());
  const pm = new Date(now.getFullYear(), now.getMonth() - 1, 1), prevM = ym(pm.getFullYear(), pm.getMonth());
  const sum = (pre) => Object.entries(d).filter(([k]) => k.startsWith(pre)).reduce((a, [, v]) => [a[0] + v[0], a[1] + v[1]], [0, 0]);
  const today = d[dayKey()] || [0, 0];
  return { days, today, month: sum(thisM), prevMonth: sum(prevM) };
}

async function pollStatus() {
  let peers = {};
  try { peers = await pppPeers(); } catch (e) { /* abaikan */ }
  // baca log xl2tpd hanya bila ada sesi yang IP asalnya belum diketahui
  if (Object.values(peers).some((i) => !pppRemoteIp(i))) await refreshPidIp().catch(() => {});
  const now = Date.now();
  let changed = false;
  for (const r of D.routers) {
    const s = STATUS.get(r.id) || { online: false, since: 0, misses: 0, known: false };
    const h = hist(r);
    const iface = peers[r.ip];
    if (iface) {
      s.misses = 0;
      s.remoteIp = pppRemoteIp(iface) || (s.iface === iface ? s.remoteIp : "") || "";
      s.iface = iface;
      if (!h.firstUp) { h.firstUp = now; changed = true; }
      if (!s.online) {
        s.online = true;
        const open = openOutage(r);
        if (open) {
          // tersambung lagi (juga bila putusnya terjadi saat panel mati)
          open.e = now;
          s.since = now;
          addLog(`${r.name} tersambung lagi setelah putus ${fmtDur(now - open.s)}`, "router");
          notify(`✅ ${r.name} tersambung lagi (putus ${fmtDur(now - open.s)})`, "up");
          changed = true;
        } else {
          const last = h.outages[h.outages.length - 1];
          // panel baru jalan: anggap tersambung sejak akhir putus terakhir
          s.since = s.known ? now : Math.max(h.firstUp, last ? last.e : 0);
          if (s.known) { addLog(`${r.name} tersambung`, "router"); notify(`✅ ${r.name} tersambung`, "up"); changed = true; }
        }
      }
      r.lastSeen = now;
      trackUsage(r, iface);
    } else if (s.online) {
      s.misses++;
      if (s.misses >= OFFLINE_AFTER) {
        s.online = false;
        s.iface = "";
        s.since = r.lastSeen || now;
        markDown(r, s.since);
        changed = true;
      }
    } else if (!s.known) {
      // panel baru jalan dan router tidak tersambung: catat putus sejak terakhir terlihat
      const open = openOutage(r);
      if (open) s.since = open.s;
      else if (h.firstUp) { s.since = r.lastSeen || now; markDown(r, s.since); changed = true; }
    }
    s.known = true;
    STATUS.set(r.id, s);
  }
  if (changed) saveData();
}

// ---------------------------------------------------------------- script MikroTik

const mtq = (s) => String(s).replace(/[\\"$?]/g, (c) => "\\" + c);   // RouterOS: \\ \" \$ \?

// Script MikroTik: cukup L2TP client. Port forward seluruhnya dikerjakan VPS.
function mikrotikScript(r) {
  const host = vpsHost() || "IP_PUBLIK_VPS";
  return [
    `# Tambah Interface L2TP Client`,
    `/interface l2tp-client remove [find comment="${MT_TAG}"]`,
    `/interface l2tp-client add disabled=no connect-to=${host} name=${MT_IFACE} user="${mtq(loginOf(r))}" password="${mtq(r.password)}" comment=${MT_TAG}`,
  ].join("\n");
}

function mikrotikRemoveScript(r) {
  return [`# Hapus Interface L2TP Client`, `/interface l2tp-client remove [find comment="${MT_TAG}"]`].join("\n");
}

// ---------------------------------------------------------------- keamanan VPS: fail2ban, blokir IP, login SSH

const F2B_JAIL_FILE = ROOT + "/etc/fail2ban/jail.d/gerbangku-lite.local";
const SSHD_DROPIN = ROOT + "/etc/ssh/sshd_config.d/00-gerbangku-lite.conf";
const CH_BLOCK = "GKL_BLOCK";   // blokir manual: tabel raw, sebelum NAT, berlaku untuk SSH, panel, L2TP, dan port forward
const SEC_DEFAULT = { enabled: false, maxretry: 5, findtime: 10, bantime: 60, ignoreip: "" };   // menit

function sec() {
  if (!D.security) D.security = {};
  D.security.f2b = Object.assign({}, SEC_DEFAULT, D.security.f2b || {});
  if (!Array.isArray(D.security.blocks)) D.security.blocks = [];
  return D.security;
}

// Data contoh fail2ban untuk mode demo
const DEMO_F2B = { bans: [], failedNow: 3, failedTotal: 1284, bannedTotal: 213, ssh: { passwordAuth: true, keys: 1, keyUsers: [{ user: "root", keys: 1 }, { user: "admin", keys: 0 }] } };
// contoh statistik login 30 hari + login terakhir
function demoSeedSec() {
  const S = secStats();
  if (Object.keys(S.days).length) return;
  const now = Date.now(), M = 60000;
  for (let i = 30; i >= 1; i--) {
    const t = now - i * DAY_MS, wave = Math.random() < 0.15 ? 4 : 1;
    const v = S.days[dayKey(t)] = {
      sshFail: Math.round(wave * (20 + Math.random() * 70)), sshOk: Math.floor(Math.random() * 3),
      panelFail: Math.random() < 0.25 ? 1 + Math.floor(Math.random() * 4) : 0, panelOk: 1 + Math.floor(Math.random() * 3),
    };
    v.sshBan = Math.round(v.sshFail / (8 + Math.random() * 6));
    v.panelBan = v.panelFail >= 5 ? 1 : 0;
  }
  const ips = ["36.85.112.47", "114.125.84.201", "182.1.73.9"];
  S.recent = [
    { t: now - 5 * M, kind: "panel", ok: true, ip: "127.0.0.1" },
    { t: now - 47 * M, kind: "ssh", ok: true, ip: ips[0], user: "root", how: "SSH key" },
    { t: now - 3 * 60 * M, kind: "panel", ok: false, ip: "103.28.52.19" },
    { t: now - 3 * 60 * M - 40000, kind: "panel", ok: false, ip: "103.28.52.19" },
    { t: now - 5 * 60 * M, kind: "panel", ok: true, ip: ips[1] },
    { t: now - 26 * 60 * M, kind: "ssh", ok: true, ip: ips[0], user: "root", how: "password" },
    { t: now - 30 * 60 * M, kind: "panel", ok: true, ip: ips[0] },
    { t: now - 2 * DAY_MS, kind: "ssh", ok: true, ip: ips[2], user: "root", how: "SSH key" },
  ];
  S.days[dayKey()] = { sshFail: 31, sshBan: 3, panelFail: 2, panelOk: 3, sshOk: 2 };
  usageDirty = true;
}
function demoTickSec() {
  const n = Math.floor(Math.random() * 3);
  if (n) { bumpSec("sshFail", n); DEMO_F2B.failedTotal += n; }
}

function demoSeedF2b() {
  const now = Date.now(), M = 60000;
  // demo: tampilkan fail2ban menyala supaya contoh blokirnya terlihat (di VPS asli bawaannya mati)
  if (!D.security || !D.security.f2b) { sec().f2b.enabled = true; saveData(); }
  DEMO_F2B.bans = [
    ["45.148.10.183", 4], ["218.92.0.112", 17], ["103.149.28.45", 26], ["194.169.175.36", 41], ["61.177.172.140", 52],
  ].map(([ip, ago]) => ({ ip, at: now - ago * M, until: now - ago * M + sec().f2b.bantime * M }));
}

function writeJail(f) {
  const ignore = ["127.0.0.1/8", "::1", vpnPrefix() + "0/24"].concat(f.ignoreip.split(/[\s,]+/).filter(Boolean));
  const txt = [
    "# Ditulis Gerbangku Lite. Diatur dari panel: Keamanan VPS.",
    "[sshd]",
    `enabled = ${f.enabled ? "true" : "false"}`,
    "backend = systemd",
    `maxretry = ${f.maxretry}`,
    `findtime = ${f.findtime * 60}`,
    `bantime = ${f.bantime < 0 ? -1 : f.bantime * 60}`,
    `ignoreip = ${ignore.join(" ")}`,
    "",
  ].join("\n");
  fs.mkdirSync(path.dirname(F2B_JAIL_FILE), { recursive: true });
  fs.writeFileSync(F2B_JAIL_FILE, txt);
}

async function f2bStatus() {
  const f = sec().f2b;
  if (DEMO) {
    const now = Date.now();
    DEMO_F2B.bans = DEMO_F2B.bans.filter((b) => f.bantime < 0 || b.until > now);
    return { installed: true, running: true, enabled: f.enabled, failedNow: f.enabled ? DEMO_F2B.failedNow : 0, failedTotal: DEMO_F2B.failedTotal, bannedTotal: DEMO_F2B.bannedTotal, bans: f.enabled ? DEMO_F2B.bans : [] };
  }
  const out = { installed: false, running: false, enabled: f.enabled, failedNow: 0, failedTotal: 0, bannedTotal: 0, bans: [] };
  if (DRY) return out;
  const ping = await run("fail2ban-client", ["ping"], { quiet: true });
  out.installed = ping.ok || /could not find|Failed to access socket|not running/i.test(ping.err);
  out.running = ping.ok;
  if (!ping.ok) return out;
  const st = await run("fail2ban-client", ["status", "sshd"], { quiet: true });
  if (!st.ok) return out;
  const num = (re) => { const m = st.out.match(re); return m ? parseInt(m[1], 10) : 0; };
  out.failedNow = num(/Currently failed:\s*(\d+)/);
  out.failedTotal = num(/Total failed:\s*(\d+)/);
  out.bannedTotal = num(/Total banned:\s*(\d+)/);
  const list = (st.out.match(/Banned IP list:\s*(.*)/) || [, ""])[1].trim().split(/\s+/).filter(Boolean);
  // waktu blokir (fail2ban 0.11+): "IP \t2026-12-12 10:00:00 + 3600 = 2026-12-12 11:00:00"
  const wt = await run("fail2ban-client", ["get", "sshd", "banip", "--with-time"], { quiet: true });
  const times = {};
  for (const line of wt.out.split("\n")) {
    const m = line.match(/^(\S+)\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\s*\+\s*(-?\d+)\s*=\s*(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)?/);
    if (m) times[m[1]] = { at: Date.parse(m[2].replace(" ", "T")), until: m[3] === "-1" ? 0 : Date.parse((m[4] || "").replace(" ", "T")) || 0 };
  }
  out.bans = list.map((ip) => Object.assign({ ip, at: 0, until: 0 }, times[ip] || {}));
  return out;
}

async function applyF2b() {
  writeJail(sec().f2b);
  if (DRY) return { ok: true };
  const ping = await run("fail2ban-client", ["ping"], { quiet: true });
  if (!ping.ok) {
    const r = await run("systemctl", ["restart", "fail2ban"], { timeout: 30000 });
    if (!r.ok) return { ok: false, error: "fail2ban belum terpasang atau gagal jalan. Jalankan ulang install.sh." };
    return { ok: true };
  }
  const r = await run("fail2ban-client", ["reload"], { timeout: 30000 });
  return r.ok ? { ok: true } : { ok: false, error: "fail2ban menolak konfigurasi: " + (r.err.trim() || r.out.trim()) };
}

function applyBlocks() {
  return serial(async () => {
    await ensureChain("raw", CH_BLOCK, "PREROUTING", 1);
    for (const b of sec().blocks) await ipt(["-t", "raw", "-A", CH_BLOCK, "-s", b.ip, "-j", "DROP", "-m", "comment", "--comment", "gkl blokir"]);
  });
}

// Kirim notifikasi untuk IP yang baru diblokir fail2ban (dicek tiap menit)
let F2B_SEEN = null;
// ---------------------------------------------------------------- statistik login
// Per hari: sshFail, sshOk, sshBan (fail2ban), panelFail, panelOk, panelBan.
// Daftar 50 login terakhir: SSH berhasil dan semua percobaan login panel.
const SEC_FIELDS = ["sshFail", "sshOk", "sshBan", "panelFail", "panelOk", "panelBan"];
function secStats() {
  if (!D.secStats || typeof D.secStats !== "object") D.secStats = {};
  const S = D.secStats;
  if (!S.days) S.days = {};
  if (!Array.isArray(S.recent)) S.recent = [];
  return S;
}
function bumpSec(field, n = 1, t) {
  if (!(n > 0)) return;
  const d = secStats().days, k = dayKey(t);
  const v = d[k] || (d[k] = {});
  v[field] = (v[field] || 0) + n;
  usageDirty = true;
}
function recentLogin(e) {
  const r = secStats().recent;
  r.unshift(e);
  if (r.length > 50) r.length = 50;
  usageDirty = true;
}
// baris journal sshd (format short-unix). Satu percobaan gagal = satu baris "Failed ... for".
const SSH_OK_RE = /^(\d+(?:\.\d+)?)\s+\S+\s+sshd(?:-session)?\[\d+\]:\s+Accepted (\S+) for (\S+) from (\S+)/;
const SSH_FAIL_RE = /^(\d+(?:\.\d+)?)\s+\S+\s+sshd(?:-session)?\[\d+\]:\s+Failed \S+ for (?:invalid user )?(\S+) from (\S+)/;
function parseSshJournal(text, since) {
  const out = { ok: [], fail: [], last: since };
  for (const line of text.split("\n")) {
    let m = line.match(SSH_OK_RE);
    if (m) {
      const t = Math.round(parseFloat(m[1]) * 1000);
      if (t > since) { out.ok.push({ t, method: m[2], user: m[3], ip: m[4] }); out.last = Math.max(out.last, t); }
      continue;
    }
    m = line.match(SSH_FAIL_RE);
    if (m) {
      const t = Math.round(parseFloat(m[1]) * 1000);
      if (t > since) { out.fail.push({ t, user: m[2], ip: m[3] }); out.last = Math.max(out.last, t); }
    }
  }
  return out;
}
async function scanSshLog() {
  if (DRY) return;
  const S = secStats(), since = S.sshSince || Date.now() - 120000;
  const r = await run("journalctl", ["-q", "--no-pager", "-o", "short-unix", "-t", "sshd", "-t", "sshd-session", "--since", "@" + Math.floor(since / 1000)], { quiet: true });
  if (!r.ok) return;
  const j = parseSshJournal(r.out, since);
  for (const e of j.fail) bumpSec("sshFail", 1, e.t);
  for (const e of j.ok) { bumpSec("sshOk", 1, e.t); recentLogin({ t: e.t, kind: "ssh", ok: true, ip: e.ip, user: e.user, how: e.method === "publickey" ? "SSH key" : "password" }); }
  // jendela 2 menit menutup baris journal yang datang terlambat; baris lama tidak dihitung dua kali
  S.sshSince = Math.max(j.last, Date.now() - 120000);
}
// jumlah IP yang diblokir fail2ban: selisih "Total banned" (kembali 0 bila fail2ban restart)
function trackF2bTotals(st) {
  const S = secStats(), p = S.f2bLast;
  if (st.running && p) bumpSec("sshBan", st.bannedTotal >= p.banned ? st.bannedTotal - p.banned : st.bannedTotal);
  if (st.running) S.f2bLast = { banned: st.bannedTotal };
}
function secView() {
  const S = secStats(), d = S.days;
  const days = [];
  for (let i = 29; i >= 0; i--) { const k = dayKey(Date.now() - i * DAY_MS); days.push(Object.assign({ k }, d[k] || {})); }
  const tot = (arr) => Object.fromEntries(SEC_FIELDS.map((f) => [f, arr.reduce((a, x) => a + (x[f] || 0), 0)]));
  return { days, today: tot(days.slice(-1)), d30: tot(days), recent: S.recent.slice(0, 15) };
}

async function watchF2b() {
  const st = await f2bStatus();
  trackF2bTotals(st);
  await scanSshLog().catch(() => {});
  if (DEMO) demoTickSec();
  const now = new Set(st.bans.map((b) => b.ip));
  if (F2B_SEEN) {
    const fresh = [...now].filter((ip) => !F2B_SEEN.has(ip));
    if (fresh.length) {
      addLog(`Fail2ban memblokir ${fresh.join(", ")} (salah password SSH)`, "keamanan");
      notify(`🚫 Fail2ban memblokir ${fresh.length > 1 ? fresh.length + " IP" : "IP"} karena salah password SSH: ${fresh.join(", ")}`, "f2b");
      saveData();
    }
  }
  F2B_SEEN = now;
}

// ---- login SSH pakai password
// User yang bisa login SSH (root + uid >= 1000 dengan shell biasa) dan jumlah SSH key masing-masing
function sshKeyUsers() {
  const count = (home) => {
    try {
      return fs.readFileSync(ROOT + home + "/.ssh/authorized_keys", "utf8").split("\n")
        .filter((l) => /^\s*(ssh-|ecdsa-|sk-)/.test(l) || /\s(ssh-|ecdsa-|sk-)\S+\s+AAAA/.test(l)).length;
    } catch (e) { return 0; }
  };
  let users = [];
  try {
    users = fs.readFileSync(ROOT + "/etc/passwd", "utf8").split("\n").map((l) => l.split(":"))
      .filter((f) => f.length >= 7 && (f[2] === "0" || (+f[2] >= 1000 && +f[2] < 60000)) && !/(nologin|false|sync)$/.test(f[6]))
      .map((f) => ({ user: f[0], home: f[5] }));
  } catch (e) { /* abaikan */ }
  if (!users.some((u) => u.user === "root")) users.unshift({ user: "root", home: "/root" });
  return users.map((u) => ({ user: u.user, keys: count(u.home) }));
}
async function sshState() {
  if (DEMO) return Object.assign({ configurable: true }, DEMO_F2B.ssh);
  const out = { passwordAuth: null, keys: 0, keyUsers: sshKeyUsers(), configurable: false };
  out.keys = out.keyUsers.reduce((a, u) => a + u.keys, 0);
  if (DRY) return out;
  const t = await run("sshd", ["-T"], { quiet: true });
  const m = t.out.match(/^passwordauthentication\s+(yes|no)/m);
  if (m) out.passwordAuth = m[1] === "yes";
  try { out.configurable = /^\s*Include\s+\/etc\/ssh\/sshd_config\.d\/\*\.conf/m.test(fs.readFileSync("/etc/ssh/sshd_config", "utf8")); } catch (e) { /* abaikan */ }
  return out;
}

async function setSshPassword(allow) {
  const cur = await sshState();
  // tanpa SSH key tetap boleh: login password bisa diaktifkan lagi dari panel ini
  if (DEMO) { DEMO_F2B.ssh.passwordAuth = allow; return { ok: true }; }
  if (!DRY && !cur.configurable) return { ok: false, error: "sshd_config VPS ini tidak memuat folder sshd_config.d, jadi tidak bisa diatur dari panel." };
  const txt = ["# Ditulis Gerbangku Lite. Diatur dari panel: Keamanan VPS.", `PasswordAuthentication ${allow ? "yes" : "no"}`, `KbdInteractiveAuthentication ${allow ? "yes" : "no"}`, ""].join("\n");
  let old = null;
  try { old = fs.readFileSync(SSHD_DROPIN, "utf8"); } catch (e) { /* belum ada */ }
  fs.mkdirSync(path.dirname(SSHD_DROPIN), { recursive: true });
  fs.writeFileSync(SSHD_DROPIN, txt, { mode: 0o644 });
  if (DRY) return { ok: true };
  const test = await run("sshd", ["-t"]);
  if (!test.ok) {
    if (old === null) fs.unlinkSync(SSHD_DROPIN); else fs.writeFileSync(SSHD_DROPIN, old);
    return { ok: false, error: "Konfigurasi SSH ditolak, dikembalikan: " + test.err.trim() };
  }
  const r = await run("systemctl", ["reload", "ssh"]);
  if (!r.ok) await run("systemctl", ["reload", "sshd"]);
  const now = await sshState();
  if (now.passwordAuth !== allow) return { ok: false, error: "Pengaturan tersimpan tetapi belum berlaku. Mungkin ada file lain di sshd_config.d yang menimpanya." };
  return { ok: true };
}

// IP atau rentang IPv4 yang boleh diblokir
function checkBlockIp(ipRaw, req) {
  const ip = String(ipRaw || "").trim();
  const [addr, bits] = ip.split("/");
  if (!net.isIPv4(addr) || (bits !== undefined && !(/^\d+$/.test(bits) && +bits >= 8 && +bits <= 32))) return { error: "Isi IPv4 atau rentang, mis. 45.148.10.183 atau 45.148.10.0/24" };
  if (/^(127\.|0\.)/.test(addr) || addr.startsWith(vpnPrefix())) return { error: "IP lokal atau IP VPN router tidak bisa diblokir" };
  const me = clientIp(req);
  if (me === addr || (bits && net.isIPv4(me) && inCidr(me, addr, +bits))) return { error: `Itu IP Anda sendiri (${me}). Anda akan terkunci dari panel.` };
  return { ip: bits && bits !== "32" ? `${addr}/${bits}` : addr };
}
function inCidr(ip, base, bits) {
  const n = (x) => x.split(".").reduce((a, o) => (a << 8) + +o, 0) >>> 0;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (n(ip) & mask) === (n(base) & mask);
}

// ---------------------------------------------------------------- ganti jaringan VPN

// "10.20.30.0/24" -> "10.20.30." (hanya /24 dari rentang IP privat)
function parseVpnNet(txt) {
  const m = String(txt || "").trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.0(?:\/24)?$/);
  if (!m || m.slice(1).some((o) => +o > 255)) return { error: "Tulis jaringan /24, mis. 10.20.30.0/24" };
  const [a, b] = [+m[1], +m[2]];
  const priv = a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  if (!priv) return { error: "Pakai IP privat: 10.x.x.0, 172.16-31.x.0, atau 192.168.x.0" };
  return { prefix: `${m[1]}.${m[2]}.${m[3]}.` };
}

// Jaringan yang sudah dipakai interface VPS (selain sesi ppp)
async function vpsNets() {
  if (DRY) return [];
  const r = await run("ip", ["-o", "-4", "addr", "show"], { quiet: true });
  return r.out.split("\n").filter((l) => l && !/\sppp\d+\s/.test(l)).map((l) => (l.match(/inet\s+(\d+\.\d+\.\d+)\.\d+/) || [])[1]).filter(Boolean);
}

function writeXl2tpdConf() {
  let txt;
  try { txt = fs.readFileSync(XL2TPD_CONF, "utf8"); } catch (e) { return; }   // belum dipasang (mode uji)
  const p = vpnPrefix();
  txt = txt.replace(/^(\s*local ip\s*=\s*).*$/m, `$1${p}1`).replace(/^(\s*ip range\s*=\s*).*$/m, `$1${p}2-${p}254`);
  fs.writeFileSync(XL2TPD_CONF, txt);
}

async function changeVpnNet(prefix) {
  const old = vpnPrefix();
  D.settings.vpnNet = prefix;
  for (const r of D.routers) r.ip = prefix + r.ip.slice(old.length);   // nomor akhir tetap sama
  saveData();
  QUIET_UNTIL = Date.now() + 3 * 60000;
  await applyL2tp();
  writeXl2tpdConf();
  await applyFirewall();
  writeJail(sec().f2b);
  if (!DRY) {
    await run("fail2ban-client", ["reload"], { quiet: true });
    await run("systemctl", ["restart", "xl2tpd"], { timeout: 30000 });
  }
  STATUS.clear();   // semua sesi tersambung ulang dengan IP baru
  if (DEMO) await pollStatus();
}

// ---------------------------------------------------------------- backup & pulihkan
// Backup = seluruh data.json (router, password L2TP, port forward, pengaturan, statistik).
function checkBackup(b) {
  const d = b && b.app === "gerbangku-lite" && b.data;
  if (!d || typeof d !== "object") return "Bukan file backup Gerbangku Lite.";
  if (!Array.isArray(d.routers) || !d.settings || typeof d.settings !== "object") return "Isi file backup tidak lengkap.";
  if (!d.admin || !d.admin.hash) return "File backup tidak memuat password admin.";
  const ips = new Set(), ports = new Set();
  for (const r of d.routers) {
    if (!r || typeof r !== "object" || !NAME_RE.test(r.name || "") || typeof r.password !== "string" || !/^\d+\.\d+\.\d+\.\d+$/.test(r.ip || "")) return "Data router di file backup rusak.";
    if (ips.has(r.ip)) return "Ada IP router ganda di file backup.";
    if (r.user != null && !NAME_RE.test(r.user)) return "Username VPN di file backup rusak.";
    ips.add(r.ip);
    for (const f of r.forwards || []) {
      if (!toPort(f.publicPort) || !toPort(f.targetPort)) return "Data port forward di file backup rusak.";
      if (ports.has(f.publicPort)) return "Ada port publik ganda di file backup.";
      ports.add(f.publicPort);
    }
  }
  const net = d.settings.vpnNet || VPN_DEFAULT;
  if (parseVpnNet(net + "0/24").error) return "Jaringan VPN di file backup tidak valid.";
  if (d.routers.some((r) => !r.ip.startsWith(net))) return "IP router di file backup tidak cocok dengan jaringan VPN-nya.";
  return "";
}
async function restoreBackup(d) {
  const keepLog = D.log;
  fs.mkdirSync(DATA_DIR, { recursive: true });
  try { fs.copyFileSync(DATA_FILE, DATA_FILE + ".sebelum-pulih"); } catch (e) { /* belum ada */ }
  fs.writeFileSync(DATA_FILE, JSON.stringify(d), { mode: 0o600 });
  loadData();
  if (!D.log.length) D.log = keepLog;
  for (const r of D.routers) if (r.usage) r.usage.cur = null;   // sesi di VPS ini berbeda
  if (D.secStats) D.secStats.f2bLast = null;
  QUIET_UNTIL = Date.now() + 3 * 60000;
  STATUS.clear();
  await applyL2tp();
  writeXl2tpdConf();
  await applyFirewall();
  await applyBlocks();
  writeJail(sec().f2b);
  if (!DRY) {
    await run("fail2ban-client", ["reload"], { quiet: true });
    await run("systemctl", ["restart", "xl2tpd"], { timeout: 30000 });
    await applyDomain(D.settings.domain || "");
  }
  saveData();
}

// ---------------------------------------------------------------- validasi

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{1,30}$/;   // juga username L2TP (beda huruf besar/kecil)
const FWD_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$/;
const DOMAIN_RE = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

function toPort(v) {
  const n = Number(v);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : 0;
}

function usedPorts(exceptFid) {
  const s = new Set();
  for (const r of D.routers) for (const f of r.forwards) if (f.id !== exceptFid) s.add(f.publicPort);
  return s;
}

function pickPort() {
  const used = usedPorts();
  const busy = listeningPorts();
  for (let p = AUTO_PORT_MIN; p <= AUTO_PORT_MAX; p++) if (!used.has(p) && !RESERVED_PORTS.has(p) && !busy.has(p)) return p;
  return 0;
}

function validateForward(b, old) {
  const f = {
    id: old ? old.id : newId(),
    name: String(b.name || "").trim(),
    proto: ["tcp", "udp", "both"].includes(b.proto) ? b.proto : "tcp",
    target: "",
    targetPort: toPort(b.targetPort),
    publicPort: b.publicPort === "" || b.publicPort == null ? 0 : toPort(b.publicPort),
    enabled: b.enabled !== false,
  };
  if (!FWD_NAME_RE.test(f.name)) return { error: "Nama port forward 1-40 karakter: huruf, angka, spasi, titik, - atau _" };
  if (!f.targetPort) return { error: "Port MikroTik harus 1-65535 (mis. 8291 untuk Winbox)" };
  if (b.publicPort !== "" && b.publicPort != null && !f.publicPort) return { error: "Port publik harus 1-65535" };
  if (!f.publicPort) f.publicPort = (old && old.publicPort) || pickPort();
  if (!f.publicPort) return { error: "Port publik otomatis sudah habis, isi manual" };
  if (RESERVED_PORTS.has(f.publicPort)) return { error: `Port ${f.publicPort} dipakai layanan VPS (SSH, panel, L2TP, web). Pilih port lain.` };
  if ((!old || old.publicPort !== f.publicPort) && listeningPorts().has(f.publicPort)) return { error: `Port ${f.publicPort} sedang dipakai aplikasi lain di VPS ini (mis. NOC Monitoring). Pilih port lain.` };
  if (usedPorts(f.id).has(f.publicPort)) return { error: `Port publik ${f.publicPort} sudah dipakai port forward lain` };
  return { f };
}

// ---------------------------------------------------------------- login dan sesi

const SESSIONS = new Map();      // token -> kedaluwarsa
const SESSION_MS = 12 * 3600 * 1000;
const FAILS = new Map();         // ip -> { n, until }

function hashPassword(pw, salt = crypto.randomBytes(16).toString("hex")) {
  return { salt, hash: crypto.scryptSync(pw, salt, 64).toString("hex") };
}
function checkPassword(pw) {
  if (!D.admin) return false;
  const h = crypto.scryptSync(String(pw), D.admin.salt, 64);
  return crypto.timingSafeEqual(h, Buffer.from(D.admin.hash, "hex"));
}

function parseCookies(req) {
  const out = {};
  for (const p of String(req.headers.cookie || "").split(";")) {
    const i = p.indexOf("=");
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  }
  return out;
}

function clientIp(req) {
  const ra = req.socket.remoteAddress || "";
  const local = ra === "127.0.0.1" || ra === "::1" || ra === "::ffff:127.0.0.1";
  if (local && req.headers["x-forwarded-for"]) return String(req.headers["x-forwarded-for"]).split(",")[0].trim();
  return ra.replace(/^::ffff:/, "");
}

function isHttps(req) {
  const ra = req.socket.remoteAddress || "";
  return /127\.0\.0\.1|::1/.test(ra) && req.headers["x-forwarded-proto"] === "https";
}

function sessionOk(req) {
  const t = parseCookies(req).gkl;
  const exp = t && SESSIONS.get(t);
  if (!exp) return false;
  if (exp < Date.now()) { SESSIONS.delete(t); return false; }
  SESSIONS.set(t, Date.now() + SESSION_MS);
  return true;
}

function startSession(req, res) {
  const t = crypto.randomBytes(32).toString("hex");
  SESSIONS.set(t, Date.now() + SESSION_MS);
  res.setHeader("set-cookie", `gkl=${t}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_MS / 1000}${isHttps(req) ? "; Secure" : ""}`);
}

// ---------------------------------------------------------------- HTTP

function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  res.end(body);
}

function readBody(req, limit = 65536) {
  return new Promise((resolve, reject) => {
    let s = "";
    req.on("data", (c) => { s += c; if (s.length > limit) { reject(new Error("terlalu besar")); req.destroy(); } });
    req.on("end", () => { try { resolve(s ? JSON.parse(s) : {}); } catch (e) { reject(new Error("JSON tidak valid")); } });
    req.on("error", reject);
  });
}

let indexCache = null, indexTag = "";
function serveIndex(req, res) {
  try {
    if (!indexCache || DEV) {
      indexCache = fs.readFileSync(INDEX_FILE);
      indexTag = '"' + crypto.createHash("sha1").update(indexCache).digest("hex").slice(0, 16) + '"';
    }
    // browser boleh menyimpan, tapi selalu menanyakan dulu apakah berubah (304 bila sama)
    if (req.headers["if-none-match"] === indexTag) { res.writeHead(304, { etag: indexTag, "cache-control": "no-cache" }); return res.end(); }
    res.writeHead(200, {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-cache",
      etag: indexTag,
      "x-frame-options": "DENY",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
    });
    res.end(indexCache);
  } catch (e) {
    res.writeHead(500); res.end("index.html tidak ditemukan");
  }
}

// Berkas di public/assets: hanya nama berkas biasa (tanpa folder), jenis yang dikenal
function serveAsset(res, name) {
  const type = ASSET_TYPES[path.extname(name)];
  if (!/^[A-Za-z0-9._-]+$/.test(name) || name.startsWith(".") || !type) { res.writeHead(404); return res.end(); }
  fs.readFile(path.join(ASSET_DIR, name), (err, buf) => {
    if (err) { res.writeHead(404); return res.end(); }
    res.writeHead(200, { "content-type": type, "cache-control": DEV ? "no-store" : "public, max-age=86400", "x-content-type-options": "nosniff" });
    res.end(buf);
  });
}

function routerView(r) {
  const s = STATUS.get(r.id) || {};
  return {
    id: r.id, name: r.name, user: loginOf(r), ip: r.ip, created: r.created, lastSeen: r.lastSeen || 0,
    online: !!s.online, since: s.since || 0, remoteIp: s.remoteIp || "",
    forwards: r.forwards.map(({ demoFail, ...f }) => f),
    firstUp: hist(r).firstUp,
    outages: hist(r).outages.filter((o) => !o.e || o.e > Date.now() - 31 * DAY_MS).map((o) => [o.s, o.e]),
    usage: usageView(r),
  };
}

async function serviceStates() {
  if (DEMO) return { xl2tpd: "active", caddy: D.settings.domain ? "active" : "inactive" };
  if (DRY) return { xl2tpd: "uji", caddy: D.settings.domain ? "uji" : "mati" };
  const r = await run("systemctl", ["is-active", "xl2tpd", "caddy"], { quiet: true });
  const [a, b] = r.out.trim().split("\n");
  return { xl2tpd: a || "tidak ada", caddy: b || "tidak ada" };
}

function vpsHealth() {
  if (DEMO) return { uptime: 1296000 + Math.floor(process.uptime()), load: [0.21, 0.18, 0.15], memUsed: 412 * 1048576, memTotal: 1024 * 1048576, cpus: 1 };
  const tot = os.totalmem(), free = os.freemem();
  return { uptime: os.uptime(), load: os.loadavg().map((x) => Math.round(x * 100) / 100), memUsed: tot - free, memTotal: tot, cpus: os.cpus().length };
}

const findRouter = (id) => D.routers.find((r) => r.id === id);

async function api(req, res, url) {
  const m = req.method;
  const p = url.pathname;

  if (m !== "GET" && req.headers["x-gk"] !== "1") return send(res, 403, { error: "Header permintaan tidak lengkap" });

  if (p === "/api/state" && m === "GET") {
    return send(res, 200, { setup: !D.admin, loggedIn: !!D.admin && sessionOk(req), dry: DRY, demo: DEMO, version: VERSION });
  }

  if (p === "/api/setup" && m === "POST") {
    if (D.admin) return send(res, 400, { error: "Password admin sudah dibuat" });
    const b = await readBody(req);
    const pw = String(b.password || "");
    if (pw.length < 8) return send(res, 400, { error: "Password minimal 8 karakter" });
    D.admin = hashPassword(pw);
    addLog("Password admin dibuat", "keamanan");
    saveData();
    startSession(req, res);
    return send(res, 200, { ok: true });
  }

  if (p === "/api/login" && m === "POST") {
    const ip = clientIp(req);
    const fl = FAILS.get(ip);
    const locked = (f) => send(res, 429, { error: "Terlalu banyak salah password.", retryAfter: Math.ceil((f.until - Date.now()) / 1000) });
    if (fl && fl.until > Date.now()) return locked(fl);
    const b = await readBody(req);
    if (!checkPassword(b.password || "")) {
      let n = fl ? fl.n : 0;
      if (fl && fl.until && fl.until <= Date.now()) n = 0;   // blokir sebelumnya sudah lewat
      n++;
      FAILS.set(ip, { n, until: n >= 5 ? Date.now() + 10 * 60000 : 0 });
      bumpSec("panelFail");
      recentLogin({ t: Date.now(), kind: "panel", ok: false, ip });
      if (n >= 5) {
        bumpSec("panelBan");
        addLog(`Login panel diblokir 10 menit untuk ${ip} (5x salah password)`, "keamanan");
        notify(`⛔ Login panel diblokir 10 menit untuk ${ip} (5x salah password)`, "panelBan");
        return locked(FAILS.get(ip));
      }
      return send(res, 401, { error: `Password salah. Sisa ${5 - n} kali percobaan.` });
    }
    FAILS.delete(ip);
    startSession(req, res);
    bumpSec("panelOk");
    recentLogin({ t: Date.now(), kind: "panel", ok: true, ip });
    addLog(`Login panel dari ${ip}`, "keamanan");
    notify(`🔑 Login panel dari ${ip}`, "login");
    return send(res, 200, { ok: true });
  }

  if (p === "/api/logout" && m === "POST") {
    SESSIONS.delete(parseCookies(req).gkl);
    res.setHeader("set-cookie", "gkl=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0");
    return send(res, 200, { ok: true });
  }

  // ---- di bawah ini wajib login
  if (!D.admin || !sessionOk(req)) return send(res, 401, { error: "Silakan masuk dulu" });

  if (p === "/api/data" && m === "GET") {
    const s = D.settings;
    return send(res, 200, {
      now: Date.now(),
      version: VERSION, dry: DRY, demo: DEMO,
      host: vpsHost(), detectedIp, vpnLocal: vpnLocal(), vpnNet: vpnPrefix() + "0/24",
      settings: { vpsDomain: s.vpsDomain || "", domain: s.domain, telegram: { enabled: s.telegram.enabled, chatId: s.telegram.chatId, hasToken: !!s.telegram.token, events: tgEvents() } },
      routers: D.routers.map(routerView),
      services: await serviceStates(),
      health: vpsHealth(),
      logCount: D.log.length,
      reservedPorts: [...RESERVED_PORTS],
    });
  }

  // Log aktivitas berhalaman: ?page=1&per=25&cat=router|keamanan|perubahan&q=teks
  if (p === "/api/log" && m === "GET") {
    const q = String(url.searchParams.get("q") || "").trim().toLowerCase().slice(0, 60);
    const cat = String(url.searchParams.get("cat") || "");
    const per = Math.min(100, Math.max(5, parseInt(url.searchParams.get("per"), 10) || 25));
    const counts = { all: D.log.length, router: 0, keamanan: 0, perubahan: 0 };
    const rows = [];
    for (const l of D.log) {
      const c = logCat(l);
      counts[c] = (counts[c] || 0) + 1;
      if ((!cat || cat === c) && (!q || l.msg.toLowerCase().includes(q))) rows.push({ t: l.t, msg: l.msg, c });
    }
    const pages = Math.max(1, Math.ceil(rows.length / per));
    const page = Math.min(pages, Math.max(1, parseInt(url.searchParams.get("page"), 10) || 1));
    return send(res, 200, { rows: rows.slice((page - 1) * per, page * per), total: rows.length, page, pages, per, counts, keepDays: LOG_KEEP_DAYS, max: LOG_MAX });
  }

  if (p === "/api/backup" && m === "GET") {
    const name = `gerbangku-lite-backup-${dayKey().replace(/-/g, "")}.json`;
    const body = JSON.stringify({ app: "gerbangku-lite", version: VERSION, at: Date.now(), host: vpsHost() || detectedIp, data: D }, null, 1);
    res.writeHead(200, { "content-type": "application/json; charset=utf-8", "content-disposition": `attachment; filename="${name}"`, "cache-control": "no-store" });
    addLog("Backup data diunduh");
    return res.end(body);
  }

  if (p === "/api/restore" && m === "POST") {
    let b;
    try { b = await readBody(req, 20 * 1048576); } catch (e) { return send(res, 400, { error: e.message === "terlalu besar" ? "File backup terlalu besar." : "File backup bukan JSON yang valid." }); }
    const err = checkBackup(b);
    if (err) return send(res, 400, { error: err });
    await restoreBackup(b.data);
    change(`Data dipulihkan dari backup (${D.routers.length} router)`);
    saveData();
    return send(res, 200, { ok: true, routers: D.routers.length });
  }

  if (p === "/api/routers" && m === "POST") {
    const b = await readBody(req);
    const name = String(b.name || "").trim();
    if (!NAME_RE.test(name)) return send(res, 400, { error: "Nama router 2-31 karakter: huruf, angka, titik, - atau _ (tanpa spasi)" });
    if (D.routers.some((r) => r.name.toLowerCase() === name.toLowerCase())) return send(res, 400, { error: "Nama router sudah dipakai" });
    const user = String(b.user || "").trim() || name;
    const ue = checkUser(user);
    if (ue) return send(res, 400, { error: ue });
    const password = String(b.password || "");
    if (password && !PASS_RE.test(password)) return send(res, 400, { error: PASS_ERR });
    const pi = parseRouterIp(b.ip);
    if (pi.error) return send(res, 400, { error: pi.error });
    const ip = pi.ip || nextVpnIp();
    if (!ip) return send(res, 400, { error: "IP VPN otomatis sudah habis: isi IP VPN secara manual" });
    const r = { id: newId(), name, password: password || randomPassword(), ip, created: Date.now(), forwards: [] };
    if (user !== name) r.user = user;
    D.routers.push(r);
    change(`Router ${name} ditambahkan (${ip})`);
    saveData();
    await applyL2tp();
    return send(res, 200, { ok: true, id: r.id });
  }

  let mm = p.match(/^\/api\/routers\/([a-f0-9]+)(\/.*)?$/);
  if (mm) {
    const r = findRouter(mm[1]);
    if (!r) return send(res, 404, { error: "Router tidak ditemukan" });
    const sub = mm[2] || "";

    if (sub === "/script" && m === "GET") {
      return send(res, 200, { script: mikrotikScript(r), removeScript: mikrotikRemoveScript(r), host: vpsHost(), password: r.password });
    }

    if (sub === "" && m === "DELETE") {
      D.routers = D.routers.filter((x) => x.id !== r.id);
      STATUS.delete(r.id);
      change(`Router ${r.name} dihapus`);
      saveData();
      await applyL2tp();
      await applyFirewall();
      await kickRouter(r.ip);
      return send(res, 200, { ok: true });
    }

    // Restart VPN: putuskan sesi L2TP, MikroTik menyambung ulang sendiri
    if (sub === "/restart" && m === "POST") {
      if (!(STATUS.get(r.id) || {}).online) return send(res, 400, { error: `${r.name} sedang tidak tersambung, tidak ada sesi untuk di-restart` });
      await kickRouter(r.ip);
      change(`Sesi VPN ${r.name} di-restart`);
      saveData();
      return send(res, 200, { ok: true });
    }

    // Diagnosa: status sesi L2TP lalu tes setiap port forward TCP dari VPS
    if (sub === "/diagnose" && m === "POST") {
      const st = STATUS.get(r.id) || {};
      const steps = [];
      steps.push(st.online
        ? { ok: true, t: "Sesi L2TP", d: `Tersambung sejak ${new Date(st.since).toLocaleString("id-ID")}${st.remoteIp ? " dari " + st.remoteIp : ""}` }
        : { ok: false, t: "Sesi L2TP", d: hist(r).firstUp ? "Tidak tersambung. Periksa internet MikroTik dan interface gerbangku di PPP → Interface." : "Belum pernah tersambung. Tempel script L2TP di MikroTik." });
      steps.push({ ok: !!vpsHost(), t: "Alamat VPS", d: vpsHost() || "IP publik VPS belum terdeteksi. Isi Domain VPS di Pengaturan." });
      if (st.online) {
        for (const f of r.forwards) {
          if (f.proto === "udp") { steps.push({ ok: null, t: `${f.name} (${f.publicPort})`, d: "UDP tidak bisa dites" }); continue; }
          const t = await testForward(r, f);
          steps.push({ ok: t.ok, t: `${f.name} · ${vpsHost()}:${f.publicPort} → ${r.ip}:${f.targetPort}`, d: t.ok ? `Terbuka (${t.ms} ms)` : t.error });
        }
      }
      return send(res, 200, { steps });
    }

    // ubah username dan/atau password VPN; password kosong = tetap, "acak" = dibuat acak
    if (sub === "/account" && m === "PUT") {
      const b = await readBody(req);
      const user = String(b.user || "").trim() || r.name;
      const ue = checkUser(user, r.id);
      if (ue) return send(res, 400, { error: ue });
      let password = r.password;
      if (b.random) password = randomPassword();
      else if (b.password) { if (!PASS_RE.test(String(b.password))) return send(res, 400, { error: PASS_ERR }); password = String(b.password); }
      if (user === loginOf(r) && password === r.password) return send(res, 400, { error: "Tidak ada yang berubah" });
      const what = [user !== loginOf(r) && `username ${loginOf(r)} → ${user}`, password !== r.password && "password"].filter(Boolean).join(" dan ");
      if (user === r.name) delete r.user; else r.user = user;
      r.password = password;
      change(`Akun VPN ${r.name} diubah: ${what}`);
      saveData();
      await applyL2tp();
      await kickRouter(r.ip);
      return send(res, 200, { ok: true });
    }

    // ubah IP VPN router: sesi diputus, router tersambung lagi sendiri dengan IP baru
    if (sub === "/ip" && m === "PUT") {
      const b = await readBody(req);
      const pi = parseRouterIp(b.ip, r.id);
      if (pi.error) return send(res, 400, { error: pi.error });
      if (!pi.ip) return send(res, 400, { error: "Isi IP VPN baru" });
      if (pi.ip === r.ip) return send(res, 400, { error: "IP itu sudah dipakai router ini" });
      const old = r.ip;
      r.ip = pi.ip;
      change(`IP VPN ${r.name} diubah: ${old} → ${r.ip}`);
      saveData();
      QUIET_UNTIL = Date.now() + 90000;
      await applyL2tp();
      await applyFirewall();
      await kickRouter(old);
      if (DEMO) await pollStatus();
      return send(res, 200, { ok: true, ip: r.ip });
    }

    if (sub === "/password" && m === "POST") {
      r.password = randomPassword();
      change(`Password L2TP ${r.name} diganti`);
      saveData();
      await applyL2tp();
      await kickRouter(r.ip);
      return send(res, 200, { ok: true });
    }

    if (sub === "/forwards" && m === "POST") {
      const v = validateForward(await readBody(req));
      if (v.error) return send(res, 400, { error: v.error });
      r.forwards.push(v.f);
      change(`Port forward ${r.name}: ${v.f.name} (port ${v.f.publicPort})`);
      saveData();
      await applyFirewall();
      return send(res, 200, { ok: true, forward: v.f });
    }

    const fm = sub.match(/^\/forwards\/([a-f0-9]+)(\/test)?$/);
    if (fm) {
      const f = r.forwards.find((x) => x.id === fm[1]);
      if (!f) return send(res, 404, { error: "Port forward tidak ditemukan" });

      if (fm[2] && m === "POST") return send(res, 200, await testForward(r, f));

      if (!fm[2] && m === "PUT") {
        const v = validateForward(await readBody(req), f);
        if (v.error) return send(res, 400, { error: v.error });
        Object.assign(f, v.f);
        change(`Port forward ${r.name}: ${f.name} diubah`);
        saveData();
        await applyFirewall();
        return send(res, 200, { ok: true });
      }

      if (!fm[2] && m === "DELETE") {
        r.forwards = r.forwards.filter((x) => x.id !== f.id);
        change(`Port forward ${r.name}: ${f.name} dihapus`);
        saveData();
        await applyFirewall();
        return send(res, 200, { ok: true });
      }
    }
  }

  if (p === "/api/vpnnet" && m === "PUT") {
    const b = await readBody(req);
    const v = parseVpnNet(b.net);
    if (v.error) return send(res, 400, { error: v.error });
    if (v.prefix === vpnPrefix()) return send(res, 400, { error: "Jaringan itu sudah dipakai sekarang" });
    if ((await vpsNets()).includes(v.prefix.slice(0, -1))) return send(res, 400, { error: `${v.prefix}0/24 bentrok dengan jaringan VPS sendiri` });
    if (sec().blocks.some((x) => x.ip.startsWith(v.prefix))) return send(res, 400, { error: "Ada IP di jaringan itu yang sedang diblokir manual. Buka blokirnya dulu." });
    const old = vpnPrefix();
    await changeVpnNet(v.prefix);
    change(`Jaringan VPN diganti: ${old}0/24 → ${v.prefix}0/24`);
    saveData();
    return send(res, 200, { ok: true });
  }

  if (p === "/api/settings" && m === "PUT") {
    const b = await readBody(req);
    const s = D.settings;
    const domain = String(b.domain || "").trim().toLowerCase();
    if (domain && !DOMAIN_RE.test(domain)) return send(res, 400, { error: "Domain panel tidak valid (contoh: panel.contoh.com)" });
    const vpsDomain = String(b.vpsDomain || "").trim().toLowerCase();
    if (vpsDomain && !DOMAIN_RE.test(vpsDomain)) return send(res, 400, { error: "Domain VPS tidak valid (contoh: vpn.contoh.com)" });
    const tg = b.telegram || {};
    const chatId = String(tg.chatId || "").trim();
    if (chatId && !/^-?\d{3,20}$|^@[A-Za-z0-9_]{4,64}$/.test(chatId)) return send(res, 400, { error: "Chat ID Telegram tidak valid" });
    const token = tg.token === undefined || tg.token === "" ? s.telegram.token : String(tg.token).trim();
    if (token && !/^\d{5,15}:[A-Za-z0-9_-]{20,80}$/.test(token)) return send(res, 400, { error: "Token bot Telegram tidak valid" });

    const events = {};
    for (const k of Object.keys(TG_EVENTS)) events[k] = tg.events && typeof tg.events[k] === "boolean" ? tg.events[k] : tgEvents()[k];
    s.telegram = { enabled: !!tg.enabled && !!token && !!chatId, token, chatId, events };
    let warn = "";
    if (vpsDomain !== (s.vpsDomain || "")) {
      // disimpan walau DNS belum mengarah (bisa menunggu propagasi); beri peringatan bila belum cocok
      if (vpsDomain && !DRY) {
        const ips = await dns.promises.resolve4(vpsDomain).catch(() => []);
        if (!ips.length) warn = `Domain VPS ${vpsDomain} belum mengarah ke IP mana pun. Buat A record ke ${detectedIp || "IP VPS"} (proxy Cloudflare dimatikan).`;
        else if (detectedIp && !ips.includes(detectedIp)) warn = `Domain VPS mengarah ke ${ips.join(", ")}, bukan ${detectedIp}. Bila memakai Cloudflare, matikan proxy (awan abu-abu) karena L2TP tidak bisa lewat proxy.`;
      }
      s.vpsDomain = vpsDomain;
      change(vpsDomain ? `Domain VPS diatur: ${vpsDomain}` : "Domain VPS dilepas, script memakai IP publik");
    }
    if (domain !== s.domain) {
      if (domain && !DRY) {
        const ips = await dns.promises.resolve4(domain).catch(() => []);
        if (!ips.length) return send(res, 400, { error: `Domain ${domain} belum mengarah ke IP mana pun. Buat A record ke ${detectedIp || "IP VPS"} dulu.` });
        if (detectedIp && !ips.includes(detectedIp)) warn = `Domain mengarah ke ${ips.join(", ")}, bukan ${detectedIp}. Bila memakai proxy Cloudflare (awan oranye), matikan dulu agar sertifikat bisa dibuat.`;
      }
      const r = await applyDomain(domain);
      if (!r.ok) return send(res, 500, { error: r.error });
      s.domain = domain;
      change(domain ? `Domain panel diatur: ${domain}` : "Domain panel dilepas");
    }
    saveData();
    return send(res, 200, { ok: true, warning: warn });
  }

  if (p === "/api/security" && m === "GET") {
    const f = sec().f2b;
    const st = await f2bStatus();
    const now = Date.now();
    const bans = []
      .concat(st.bans.map((b) => ({ ip: b.ip, source: "f2b", at: b.at, until: b.until, note: "Salah password SSH" })))
      .concat(sec().blocks.map((b) => ({ ip: b.ip, source: "manual", at: b.at, until: 0, note: b.note || "" })))
      .concat([...FAILS].filter(([, v]) => v.until > now).map(([ip, v]) => ({ ip, source: "panel", at: v.until - 10 * 60000, until: v.until, note: "5x salah password panel" })));
    return send(res, 200, { f2b: Object.assign({}, f, { installed: st.installed, running: st.running, failedNow: st.failedNow, failedTotal: st.failedTotal, bannedTotal: st.bannedTotal }), bans, ssh: await sshState(), myIp: clientIp(req), stats: secView() });
  }

  if (p === "/api/security/f2b" && m === "PUT") {
    const b = await readBody(req);
    const int = (v, lo, hi) => { const n = Number(v); return Number.isInteger(n) && n >= lo && n <= hi ? n : null; };
    const maxretry = int(b.maxretry, 1, 50), findtime = int(b.findtime, 1, 1440), bantime = b.bantime === -1 || b.bantime === "-1" ? -1 : int(b.bantime, 1, 525600);
    if (maxretry === null) return send(res, 400, { error: "Batas salah password 1-50 kali" });
    if (findtime === null) return send(res, 400, { error: "Rentang waktu 1-1440 menit" });
    if (bantime === null) return send(res, 400, { error: "Lama blokir 1-525600 menit, atau permanen" });
    const ignoreip = String(b.ignoreip || "").trim();
    for (const x of ignoreip.split(/[\s,]+/).filter(Boolean)) {
      const [a, bits] = x.split("/");
      if (!net.isIP(a) || (bits !== undefined && !/^\d+$/.test(bits))) return send(res, 400, { error: `IP pengecualian tidak valid: ${x}` });
    }
    const f = sec().f2b;
    const was = f.enabled;
    Object.assign(f, { enabled: b.enabled !== false, maxretry, findtime, bantime, ignoreip });
    const r = await applyF2b();
    if (!r.ok) return send(res, 500, { error: r.error });
    change(was !== f.enabled ? `Fail2ban SSH ${f.enabled ? "diaktifkan" : "dimatikan"}` : "Pengaturan fail2ban SSH diubah", "keamanan");
    saveData();
    return send(res, 200, { ok: true });
  }

  if (p === "/api/security/block" && m === "POST") {
    const b = await readBody(req);
    const v = checkBlockIp(b.ip, req);
    if (v.error) return send(res, 400, { error: v.error });
    if (sec().blocks.some((x) => x.ip === v.ip)) return send(res, 400, { error: `${v.ip} sudah diblokir` });
    sec().blocks.push({ ip: v.ip, note: String(b.note || "").trim().slice(0, 60), at: Date.now() });
    await applyBlocks();
    change(`IP ${v.ip} diblokir manual`, "keamanan");
    saveData();
    return send(res, 200, { ok: true });
  }

  if (p === "/api/security/unblock" && m === "POST") {
    const b = await readBody(req);
    const ip = String(b.ip || "").trim();
    if (b.source === "manual") {
      const n = sec().blocks.length;
      sec().blocks = sec().blocks.filter((x) => x.ip !== ip);
      if (sec().blocks.length === n) return send(res, 404, { error: "IP tidak ada di daftar blokir manual" });
      await applyBlocks();
    } else if (b.source === "panel") {
      FAILS.delete(ip);
    } else {
      if (!net.isIP(ip)) return send(res, 400, { error: "IP tidak valid" });
      if (DEMO) DEMO_F2B.bans = DEMO_F2B.bans.filter((x) => x.ip !== ip);
      else if (!DRY) {
        const r = await run("fail2ban-client", ["set", "sshd", "unbanip", ip]);
        if (!r.ok) return send(res, 500, { error: "fail2ban gagal membuka blokir: " + (r.err.trim() || r.out.trim()) });
      }
    }
    change(`Blokir IP ${ip} dibuka`, "keamanan");
    saveData();
    return send(res, 200, { ok: true });
  }

  if (p === "/api/security/ssh" && m === "PUT") {
    const b = await readBody(req);
    const allow = b.passwordAuth === true;
    const r = await setSshPassword(allow);
    if (!r.ok) return send(res, 400, { error: r.error });
    change(allow ? "Login SSH pakai password diizinkan" : "Login SSH pakai password dimatikan (hanya SSH key)", "keamanan");
    saveData();
    return send(res, 200, { ok: true });
  }

  if (p === "/api/telegram/test" && m === "POST") {
    const b = await readBody(req);
    const tg = { token: b.token || D.settings.telegram.token, chatId: b.chatId || D.settings.telegram.chatId };
    return send(res, 200, await telegramSend("Gerbangku: tes notifikasi berhasil 👍", tg));
  }

  if (p === "/api/password" && m === "POST") {
    const b = await readBody(req);
    if (!checkPassword(b.old || "")) return send(res, 400, { error: "Password lama salah" });
    if (String(b.new || "").length < 8) return send(res, 400, { error: "Password baru minimal 8 karakter" });
    D.admin = hashPassword(String(b.new));
    SESSIONS.clear();
    startSession(req, res);
    change("Password admin diganti", "keamanan");
    saveData();
    return send(res, 200, { ok: true });
  }

  return send(res, 404, { error: "Tidak ditemukan" });
}

// Tes dari VPS ke IP VPN router:port publik (hanya TCP)
function testForward(r, f) {
  if (f.proto === "udp") return Promise.resolve({ ok: false, error: "Tes hanya bisa untuk TCP" });
  if (DEMO) {
    if (!(STATUS.get(r.id) || {}).online) return Promise.resolve({ ok: false, error: `${r.name} sedang tidak tersambung ke VPS` });
    return Promise.resolve(f.demoFail ? { ok: false, error: `Ditolak: port ${f.targetPort} tidak aktif di MikroTik (IP → Services)` } : { ok: true, ms: 30 + Math.floor(Math.random() * 60) });
  }
  if (DRY) return Promise.resolve({ ok: false, error: "Mode uji lokal: tes koneksi tidak dijalankan" });
  if (!(STATUS.get(r.id) || {}).online) return Promise.resolve({ ok: false, error: `${r.name} sedang tidak tersambung ke VPS` });
  return new Promise((resolve) => {
    const t0 = Date.now();
    const s = net.connect({ host: r.ip, port: f.targetPort, timeout: 5000 });
    s.on("connect", () => { s.destroy(); resolve({ ok: true, ms: Date.now() - t0 }); });
    s.on("timeout", () => { s.destroy(); resolve({ ok: false, error: `Tidak ada jawaban dalam 5 detik. Pastikan layanan port ${f.targetPort} aktif di IP → Services dan tidak diblokir firewall MikroTik.` }); });
    s.on("error", (e) => resolve({ ok: false, error: e.code === "ECONNREFUSED" ? `Ditolak: port ${f.targetPort} tidak aktif di MikroTik (IP → Services)` : "Gagal: " + e.message }));
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  try {
    if (url.pathname.startsWith("/api/")) return await api(req, res, url);
    if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) return serveIndex(req, res);
    if (req.method === "GET" && url.pathname.startsWith("/assets/")) return serveAsset(res, url.pathname.slice(8));
    res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
    res.end("Tidak ditemukan");
  } catch (e) {
    console.error(e);
    if (!res.headersSent) send(res, 500, { error: e.message || "Kesalahan server" });
  }
});

// ---------------------------------------------------------------- mulai

// ---------------------------------------------------------------- data contoh (GERBANGKU_DEMO=1)

function seedDemo() {
  if (D.admin || D.routers.length) return;
  const now = Date.now(), H = 3600000, M = 60000;
  D.admin = hashPassword("demo1234");
  D.settings.domain = "panel.contoh-net.id";
  D.settings.vpsDomain = "vpn.contoh-net.id";
  D.settings.telegram = { enabled: true, token: "1234567890:AAH-demo-token-bukan-asli-xxxxxxxxxx", chatId: "-1001234567890" };
  const fw = (name, proto, target, targetPort, publicPort, extra) => Object.assign({ id: newId(), name, proto, target, targetPort, publicPort, enabled: true }, extra || {});
  // out: [mulai (menit lalu), lama (menit)]; lama 0 = masih putus
  const mk = (name, n, online, remoteIp, ageH, forwards, out) => {
    const created = now - ageH * H;
    const outages = (out || []).map(([ago, len]) => ({ s: now - ago * M, e: len ? now - ago * M + len * M : 0 }));
    const open = outages.find((o) => !o.e);
    return {
      id: newId(), name, password: randomPassword(), ip: vpnPrefix() + n, created, forwards,
      lastSeen: out ? (open ? open.s : now) : 0,
      hist: { firstUp: out ? created + 20 * M : 0, outages },
      demo: { online, remoteIp },
    };
  };
  const D1 = 1440;
  D.routers = [
    mk("kantor-pusat", 10, true, "36.85.112.47", 24 * 40, [
      fw("Winbox", "tcp", "", 8291, 20000), fw("WebFig", "tcp", "", 80, 20001),
      fw("SSH", "tcp", "", 22, 20002), fw("API", "tcp", "", 8728, 20003),
    ], [[12 * D1 + 300, 14], [6 * D1 + 140, 8]]),
    mk("cabang-makassar", 11, true, "114.125.84.201", 24 * 32, [
      fw("Winbox", "tcp", "", 8291, 20010), fw("WebFig", "tcp", "", 80, 20011),
      fw("API SSL", "tcp", "", 8729, 20012), fw("Telnet", "tcp", "", 23, 20013, { demoFail: true }),
    ], [[20 * D1 + 600, 130], [9 * D1 + 200, 25], [3 * D1 + 90, 40], [3, 1]]),
    mk("gudang-maros", 12, true, "182.1.73.9", 24 * 21, [
      fw("Winbox", "tcp", "", 8291, 20020), fw("WebFig", "tcp", "", 80, 20021),
    ], [[15 * D1 + 420, 5], [2 * D1 + 123, 3]]),
    mk("rt-starlink-btp", 13, false, "", 24 * 12, [
      fw("Winbox", "tcp", "", 8291, 20030), fw("WebFig HTTPS", "tcp", "", 443, 20031),
    ], [[11 * D1 + 100, 190], [9 * D1 + 700, 12], [7 * D1 + 30, 35], [4 * D1 + 500, 9], [1 * D1 + 260, 50], [197, 0]]),
    mk("tower-sudiang", 14, true, "98.97.21.144", 24 * 5, [
      fw("Winbox", "tcp", "", 8291, 20040), fw("SSH", "tcp", "", 22, 20041),
    ], [[2 * D1 + 60, 18], [56, 20]]),
    mk("rumah-owner", 15, false, "", 30, [], null),
  ];
  const L = (agoMin, msg) => ({ t: now - agoMin * M, msg });
  D.log = [
    L(2, "cabang-makassar tersambung lagi setelah putus 1 menit"), L(3, "cabang-makassar terputus"), L(9, "Port forward kantor-pusat: API (port 20003)"),
    L(36, "tower-sudiang tersambung lagi setelah putus 20 menit"), L(56, "tower-sudiang terputus"), L(197, "rt-starlink-btp terputus"), L(240, "Port forward cabang-makassar: Telnet (port 20013)"),
    L(60 * 7, "Router rumah-owner ditambahkan (10.11.255.15)"), L(60 * 26, "Domain VPS diatur: vpn.contoh-net.id"),
    L(60 * 26 + 5, "Password admin dibuat"),
  ];
  saveData();
  console.log("Data contoh dibuat. Password admin demo: demo1234");
}

// contoh pemakaian data 62 hari terakhir (juga untuk folder demo lama yang belum punya)
function demoSeedUsage() {
  const W = { "kantor-pusat": 3, "cabang-makassar": 2, "gudang-maros": 1, "tower-sudiang": 1.4, "rt-starlink-btp": 0.7 };
  for (const r of D.routers) {
    const u = usage(r);
    if (Object.keys(u.days).length || !hist(r).firstUp) continue;
    const w = W[r.name] || 1;
    for (let i = 61; i >= 1; i--) {
      const t = Date.now() - i * DAY_MS;
      if (t < hist(r).firstUp) continue;
      const spike = Math.random() < 0.12 ? 6 : 1;   // sesekali unduh backup/upgrade RouterOS
      const down = Math.round(w * spike * (15 + Math.random() * 120) * 1e6);
      u.days[dayKey(t)] = [Math.round(down * (0.15 + Math.random() * 0.2)), down];
    }
    usageDirty = true;
  }
}

async function main() {
  loadData();
  if (DEMO) seedDemo();
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (DEMO) console.log("Mode demo: data contoh, router pura-pura tersambung. Password admin: demo1234");
  else if (DRY) console.log("Mode uji: perintah sistem hanya dicatat, tidak dijalankan.");
  await applyL2tp();
  const n = await applyFirewall();
  await applyBlocks();
  if (DEMO) { demoSeedF2b(); demoSeedUsage(); demoSeedSec(); }
  console.log(`Aturan port forward diterapkan: ${n}`);
  server.listen(PORT, () => {
    console.log(`Gerbangku Lite ${VERSION} berjalan di port ${PORT}`);
    if (!D.admin) console.log("Password admin belum dibuat: buka panel di browser untuk membuatnya.");
  });
  detectPublicIp().catch(() => {});
  setInterval(() => detectPublicIp().catch(() => {}), 3600 * 1000);
  pollStatus().catch(() => {});
  setInterval(() => pollStatus().catch((e) => console.error("status:", e.message)), POLL_MS);
  // pemakaian data disimpan ke disk tiap 5 menit (bukan tiap 20 detik)
  setInterval(() => { try { pruneUsage(); if (usageDirty) { usageDirty = false; saveData(); } } catch (e) { console.error("pemakaian:", e.message); } }, 5 * 60000);
  setInterval(() => { try { saveData(); } catch (e) { /* abaikan */ } }, 5 * 60000);
  watchF2b().catch(() => {});
  setInterval(() => watchF2b().catch(() => {}), 60000);   // lastSeen tetap akurat bila panel mati
}

for (const sig of ["SIGTERM", "SIGINT"]) process.on(sig, () => { try { saveData(); } catch (e) { /* abaikan */ } process.exit(0); });
main().catch((e) => { console.error(e); process.exit(1); });
