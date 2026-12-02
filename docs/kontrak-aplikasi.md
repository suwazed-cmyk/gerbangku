# Kontrak aplikasi Gerbangku

Aturan agar sebuah aplikasi (Bilingku, ACSPro, dan berikutnya) bisa dipasang dari menu **Aplikasi** di panel dan terasa menyatu: dibuka lewat alamat panel, login cukup sekali di panel, dan bisa memakai data router dari panel.

Setiap aplikasi tetap **satu repo sendiri** dengan lisensinya sendiri, dan tetap bisa dipasang **mandiri** tanpa Gerbangku.

## 1. Dua mode, satu repo

| | Mode mandiri | Mode add-on (dari panel) |
|---|---|---|
| Dipasang dengan | `bash install.sh` | tombol **Pasang** di menu Aplikasi |
| Alamat | port atau domain aplikasi sendiri | lewat panel: path (`/billing`) atau subdomain |
| Mendengar di | sesuai pengaturan aplikasi | **hanya `127.0.0.1:<port>`** |
| Login | login aplikasi sendiri | login panel (lihat bagian 4) |
| Daftar router | diisi di aplikasi | diambil dari panel (bagian 5) |

**Cara aplikasi mengenali modenya:** file `data/panel-link.json` di folder aplikasi. File ini ditulis panel saat aplikasi dipasang. Ada file → mode add-on. Tidak ada → mode mandiri.

```json
{
  "url": "http://127.0.0.1:8088",
  "key": "<kunci rahasia aplikasi>",
  "prefix": "/billing",
  "nbi": "http://127.0.0.1:7557"
}
```

- `url`: alamat lokal panel untuk API aplikasi (bagian 5).
- `key`: kunci rahasia bersama panel dan aplikasi. Jangan ditampilkan atau dicatat di log.
- `prefix`: path aplikasi di panel. Bisa diganti pemilik panel, jadi jangan ditulis tetap di kode.
- `nbi`: alamat GenieACS NBI bila ada (khusus aplikasi ACS).

## 2. File manifest di repo: `gerbangku-app.json`

Diletakkan di akar repo aplikasi. Panel membacanya dari folder aplikasi yang terpasang.

```json
{
  "id": "bilingku",
  "panelLogin": true,
  "public": ["/portal", "/isolir", "/api/bayar/callback", "/assets"]
}
```

| Kunci | Wajib | Arti |
|---|---|---|
| `id` | ya | sama dengan id aplikasi di panel |
| `panelLogin` | ya | `true` = aplikasi hanya bisa dibuka setelah login panel, dan aplikasi menerima login dari panel |
| `public` | tidak | path (di dalam aplikasi, tanpa prefix) yang tetap terbuka tanpa login: portal pelanggan, halaman isolir, callback pembayaran, aset halaman publik |

Aplikasi **tanpa** manifest, atau dengan `panelLogin` bukan `true`, diteruskan panel apa adanya (perilaku lama).

Untuk aplikasi yang tidak bisa membaca header login (misalnya UI GenieACS di ACS-Pro), isi `"login": "genieacs-jwt"`: panel menyisipkan cookie login GenieACS (`genieacs-ui-jwt`, ditandatangani dengan `GENIEACS_UI_JWT_SECRET` dari `/opt/genieacs/genieacs.env`) untuk akun admin GenieACS.

Aplikasi yang butuh pemasangan sistem sendiri (paket apt, database) mengisi `"install": "install.sh --addon"`; panel menjalankan perintah itu sebagai langkah pemasangan.

Path di `public` cocok untuk path itu sendiri dan semua di bawahnya: `"/portal"` mencakup `/portal` dan `/portal/123`, tetapi bukan `/portalku`.

## 3. Alamat di bawah prefix

Lewat path, panel membuang prefix sebelum meneruskan: `/billing/pelanggan` sampai di aplikasi sebagai `/pelanggan`. Panel juga mengirim:

- `X-Forwarded-Prefix: /billing`
- `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Forwarded-For`

Aplikasi harus membuat tautan, redirect, dan aset dengan prefix itu (atau dengan path relatif). Redirect `Location: /x` dari aplikasi otomatis diubah panel menjadi `/billing/x`.

## 4. Login lewat panel

Bila pengunjung sudah login panel, setiap permintaan ke aplikasi membawa tiga header:

```
X-Gerbangku-User: admin
X-Gerbangku-Time: 1764560000          (detik Unix)
X-Gerbangku-Sig:  hex(HMAC-SHA256(key, user + "\n" + time))
```

Aplikasi menganggap pengunjung sudah masuk (sebagai admin) **hanya bila**:

1. aplikasi berjalan dalam mode add-on (ada `data/panel-link.json`);
2. `time` tidak lebih dari 60 detik dari jam server;
3. tanda tangan cocok, dibandingkan dengan perbandingan waktu-tetap (timing-safe).

Panel selalu membuang header `X-Gerbangku-*` yang dikirim dari luar, dan tidak meneruskan cookie sesi panel. Dalam mode mandiri, abaikan header ini sepenuhnya.

Bila belum login panel:

- halaman (GET dengan `Accept: text/html`) dialihkan ke login panel, lalu kembali ke alamat semula setelah login;
- permintaan lain dijawab `401 {"error": "Login panel dulu."}`;
- path di `public` tetap diteruskan tanpa header login.

Aplikasi di **subdomain** (misalnya `billing.domain.com`) memakai tiket sekali pakai dari panel utama untuk membuat sesinya sendiri. Sesi itu terikat ke sesi panel: ikut berakhir saat panel logout atau kedaluwarsa. Aplikasi tidak perlu melakukan apa pun untuk ini.

**Logout otomatis.** Polling dan XHR `GET` dari aplikasi tidak memperpanjang sesi panel; yang dihitung aktivitas hanya membuka halaman dan permintaan selain `GET`/`HEAD`. Panel menyisipkan `<script src="/__gerbangku/aktif.js">` ke halaman HTML aplikasi (respons 200 `text/html` tanpa kompresi; panel meminta `Accept-Encoding: identity` untuk navigasi halaman). Skrip itu melaporkan klik/ketik/gulir ke panel tiap menit dan memuat ulang halaman begitu sesi berakhir. Bila aplikasi memakai Content-Security-Policy, izinkan skrip dari `'self'`.

Contoh pemeriksaan di Node.js:

```js
const crypto = require("crypto");
function panelUser(req, link) {
  const u = req.headers["x-gerbangku-user"], t = req.headers["x-gerbangku-time"], s = String(req.headers["x-gerbangku-sig"] || "");
  if (!link || !u || !t || !s) return null;
  if (Math.abs(Date.now() / 1000 - Number(t)) > 60) return null;
  const want = crypto.createHmac("sha256", link.key).update(`${u}\n${t}`).digest("hex");
  return s.length === want.length && crypto.timingSafeEqual(Buffer.from(s), Buffer.from(want)) ? u : null;
}
```

Contoh di PHP:

```php
function panel_user(array $link): ?string {
  $u = $_SERVER['HTTP_X_GERBANGKU_USER'] ?? ''; $t = $_SERVER['HTTP_X_GERBANGKU_TIME'] ?? ''; $s = $_SERVER['HTTP_X_GERBANGKU_SIG'] ?? '';
  if ($u === '' || $t === '' || $s === '' || abs(time() - (int)$t) > 60) return null;
  return hash_equals(hash_hmac('sha256', "$u\n$t", $link['key']), $s) ? $u : null;
}
```

## 5. API panel untuk aplikasi

Hanya dari `127.0.0.1`, dengan header `X-Addon-Key: <key dari panel-link.json>`.

| Permintaan | Isi |
|---|---|
| `GET {url}/api/addon/routers` | nama dan versi panel, serta daftar router: id, nama, jalur VPN, alamat router, alamat VPS di VPN, subnet LAN, IP virtual, status |
| `POST {url}/api/addon/ont-open` | buka web ONT lewat pintu web ONT panel (khusus aplikasi ACS) |

Nama panel bisa diganti pemiliknya. Untuk pesan ke pengguna, ambil nama dari `panel.name` di respons `/api/addon/routers`, bukan tulisan "Gerbangku".

## 6. Pemasangan (`install.sh`)

- `bash install.sh` memasang mode mandiri. Bila Gerbangku terdeteksi di VPS yang sama (layanan `gerbangku` atau folder `/opt/gerbangku`), script berhenti tanpa mengubah apa pun dan menyarankan pemasangan dari menu Aplikasi di panel. Pengecekan memakai nama layanan dan folder itu, yang tidak berubah walaupun nama panel diganti.
- Mode add-on dipasang oleh panel. Bila aplikasi butuh langkah pasang sendiri, sediakan `bash install.sh --addon`. Opsi ini wajib menemukan `data/panel-link.json`; tanpa file itu, script berhenti dengan pesan bahwa mode add-on hanya bisa dipasang dari menu Aplikasi di panel.
- Data aplikasi disimpan di `data/`. Panel mempertahankan folder itu saat memperbarui dan, bila diminta, saat melepas aplikasi.
