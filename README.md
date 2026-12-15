# Gerbangku Lite

VPN hub sederhana untuk banyak MikroTik: **L2TP tanpa IPsec** + **port forward**, dengan panel web.
Router di balik NAT, CGNAT, atau Starlink tetap bisa diremote (Winbox, WebFig, SSH, API) lewat IP publik VPS.

## Fitur

- L2TP (tanpa IPsec) untuk RouterOS v6 dan v7. Setiap router mendapat IP VPN tetap `10.11.255.10` sampai `.250`, sedangkan VPS memakai `10.11.255.1`. Jaringan VPN bisa diganti dari panel (Pengaturan → Umum); router tersambung lagi sendiri dengan IP baru.
- Port forward `IP_VPS:port publik` ke layanan MikroTik (Winbox, WebFig, SSH, API) lewat VPN.
- Script MikroTik singkat (hanya L2TP client), tinggal tempel, dan aman ditempel ulang. Ada juga script hapus.
- Dashboard ringkasan: router, uptime, pemakaian VPN, keamanan, dan status layanan/pengaturan.
- Uptime 24 jam / 7 hari / 30 hari dan riwayat putus per router.
- **Pemakaian data VPN** per router: per hari (30 hari), hari ini, bulan ini, dan bulan lalu. Yang dihitung hanya lalu lintas lewat VPN ke VPS, bukan internet LAN MikroTik.
- Status tersambung/terputus, IP asal koneksi router, dan log aktivitas.
- Notifikasi Telegram yang bisa dipilih per jenis: router terputus, tersambung lagi, IP diblokir fail2ban, IP diblokir di panel, login panel, dan perubahan.
- **Domain VPS** untuk script MikroTik dan port forward (A record ke IP VPS, proxy Cloudflare mati); pindah VPS cukup ubah A record. Kosong = pakai IP publik VPS yang terdeteksi otomatis.
- Domain + HTTPS untuk panel (terpisah dari Domain VPS, sertifikat otomatis lewat Caddy).
- Login admin dengan blokir 10 menit setelah 5 kali salah password.
- **Keamanan VPS**: fail2ban untuk SSH (atur batas salah password dan lama blokir), blokir/buka blokir IP manual, sakelar untuk mematikan login SSH pakai password (hanya SSH key), serta statistik percobaan login SSH dan panel 30 hari dan daftar login terakhir.
- **Backup & pulihkan** seluruh data dari panel (Pengaturan → Umum), untuk cadangan atau pindah VPS.
- Tanpa dependensi npm: hanya Node.js 18+.
- Tampilan memakai sistem desain bersama aplikasi Gerbangku (`gk-ui.css`): sidebar, tema terang/gelap, font Plus Jakarta Sans + JetBrains Mono.

## Port forward

```
Internet ──► VPS:20010 ──(L2TP)──► MikroTik 10.11.255.11:8291 (Winbox)
             iptables DNAT + MASQUERADE
```

Semua port forward dikerjakan VPS. MikroTik tidak perlu aturan NAT, jadi script MikroTik tidak
berubah saat port forward ditambah atau diubah.

Bila Winbox lewat VPS tidak bisa dibuka karena firewall bawaan MikroTik
(*defconf: drop all not coming from LAN*), tempel sekali:

```
/interface list member add list=LAN interface=gerbangku comment=gerbangku
```

## Pemasangan di VPS

Persyaratan: VPS **Ubuntu 20.04/22.04/24.04** atau **Debian 11/12** (KVM, x86_64/arm64), login sebagai root atau user yang bisa `sudo`.

Ambil dari GitHub (atau salin folder ini ke VPS dengan WinSCP / `scp -r`), lalu jalankan:

```bash
git clone https://github.com/suwazed-cmyk/gerbangku.git gerbangku-lite
cd gerbangku-lite
sudo bash install.sh      # atau tanpa sudo bila login sebagai root
```

Pembaruan: `cd gerbangku-lite && git pull && sudo bash install.sh`.

Tidak perlu `apt upgrade` lebih dulu: `install.sh` menjalankan `apt update` sendiri, hanya memasang
paket yang dibutuhkan (tanpa paket rekomendasi), lalu menghapus berkas unduhan paket agar disk tetap hemat.
Bila server paket VPS bermasalah atau repositori *universe* mati, sumber paket diperbaiki otomatis.

Setelah selesai, buka `http://IP_VPS:8088` dan buat password admin.

Yang dipasang: xl2tpd + ppp (paket resmi), Node.js 22 (dari nodejs.org, dicek SHA256), Caddy
(dari repo resmi Caddy; baru dinyalakan setelah domain diisi), dan layanan systemd `gerbangku-lite`.

Bila VPS punya firewall dari provider, buka port **1701/udp** (L2TP), **8088/tcp** (panel),
**80 dan 443/tcp** (bila memakai domain), serta port publik setiap port forward.

> Gerbangku Lite tidak bisa dipasang bersamaan dengan Gerbangku versi penuh di VPS yang sama,
> karena keduanya memakai xl2tpd dan `/etc/ppp/chap-secrets`.

> Gerbangku Lite **bisa** satu VPS dengan NOC Monitoring. Keduanya memakai Caddy yang sama:
> tiap aplikasi menulis situsnya di `/etc/caddy/sites/*.caddy`, dan `/etc/caddy/Caddyfile`
> hanya meng-import folder itu. Pakai domain berbeda untuk masing-masing.

### Menghapus

```bash
bash hapus.sh
```

## Memakai panel

1. **Router → Tambah router**: isi nama (huruf, angka, titik, `-` atau `_`, tanpa spasi). Username VPN, password VPN, dan IP VPN boleh diisi sendiri; bila dikosongkan, username = nama router, password dibuat acak, dan IP dipilih otomatis. Script MikroTik langsung muncul.
   Ketiganya bisa diubah lagi dari menu **⋯** di halaman router (*Ubah username & password*, *Ubah IP VPN*).
2. Tempel script di **Winbox → New Terminal**. Dalam beberapa detik router tampil *Tersambung*.
3. Buka router itu → **Port Forwarding → Tambah port**. Pilih layanan (Winbox 8291, API 8728, WebFig 80, SSH 22, atau Custom); port MikroTik tetap bisa diubah.
   Kosongkan port publik agar dipilih otomatis (mulai 20000).
4. Tekan **Tes**, lalu buka Winbox ke `IP_VPS:port publik`.

Port yang tidak bisa dipakai sebagai port publik: 22, 25, 53, 80, 443, 1701, 2019, dan port panel (8088).

## Keamanan VPS

Menu **Keamanan VPS** di panel:

- **Fail2ban SSH** (bawaan **mati**, nyalakan dengan sakelar di panel): IP yang salah password SSH berkali-kali diblokir otomatis. Batas, rentang waktu, lama blokir (sampai permanen), dan IP pengecualian diatur dari panel (`/etc/fail2ban/jail.d/gerbangku-lite.local`). Jaringan VPN router tidak pernah diblokir.
- **IP diblokir**: daftar dari fail2ban, blokir manual, dan salah login panel, masing-masing bisa dibuka. Blokir manual (IPv4 atau rentang) memblokir semua akses ke VPS, termasuk port forward. IP Anda sendiri, IP lokal, dan IP VPN tidak bisa diblokir.
- **Percobaan login**: grafik 30 hari SSH gagal, panel gagal, IP diblokir fail2ban, dan login berhasil, dibaca dari journal `sshd` setiap menit. Daftar **Login terakhir** berisi SSH yang berhasil masuk dan semua percobaan login panel.
- **Login SSH**: matikan login pakai password sehingga hanya SSH key yang bisa masuk (`/etc/ssh/sshd_config.d/00-gerbangku-lite.conf`). Bisa diaktifkan lagi kapan saja dari panel, walaupun root belum punya SSH key. Konfigurasi dicek dengan `sshd -t` sebelum diterapkan. Sesi SSH yang sedang terbuka tidak terputus.

## Backup dan pindah VPS

**Pengaturan → Umum → Backup data → Unduh backup** menyimpan seluruh data: router, password L2TP,
port forward, pengaturan (termasuk token Telegram), password admin, dan statistik. Simpan file ini
di tempat aman.

Pindah VPS: pasang Gerbangku Lite di VPS baru, buat password admin sementara, lalu
**Pulihkan dari file**. Setelah itu arahkan A record **Domain VPS** ke IP VPS baru; router yang
memakai domain tersambung sendiri tanpa menempel script ulang. Data lama disimpan sebagai
`data.json.sebelum-pulih`.

## Panel lewat HTTPS

Sebelum **Domain panel** diisi, panel dibuka lewat `http://IP_VPS:8088` tanpa enkripsi, dan panel
menampilkan peringatan. Isi Domain panel agar bisa dibuka lewat `https://`.

## Keamanan L2TP

L2TP tanpa IPsec **tidak mengenkripsi lalu lintas**. Login router memakai MS-CHAPv2. Pilihan ini
cocok untuk remote manajemen, tetapi sebaiknya tetap pakai protokol yang sudah terenkripsi di
atasnya (Winbox, HTTPS, SSH). Password L2TP tiap router dibuat acak dan bisa diganti dari panel.

## Pengembangan lokal (Windows)

- `jalankan-demo.bat` membuka panel berisi **data contoh**: 6 router (4 tersambung, 1 terputus, 1 menunggu pemasangan), 14 port forward, pemakaian data, statistik login, dan log. Password: `demo1234`.
- `jalankan-lokal.bat` membuka panel kosong untuk mencoba dari awal.

Setelah itu buka http://localhost:8088.

Di luar Linux, panel berjalan dalam **mode uji**: perintah `iptables`, `systemctl`, dan `ip` tidak
dijalankan, hanya dicatat di jendela terminal. Data uji tersimpan di folder `gerbangku-lite-data`
di sebelah folder proyek. `index.html` dibaca ulang setiap kali halaman dimuat, jadi perubahan
tampilan cukup dilihat dengan refresh. Perubahan `server.js` perlu restart (Ctrl+C, lalu jalankan lagi).

Variabel lingkungan:

| Variabel | Fungsi |
|---|---|
| `GERBANGKU_PORT` | Port panel (bawaan 8088) |
| `GERBANGKU_FSROOT` | Awalan path `/opt`, `/etc`, `/var` untuk uji |
| `GERBANGKU_DRYRUN=1` | Paksa mode uji di Linux |
| `GERBANGKU_DEV=1` | Baca ulang `index.html` setiap request |
| `GERBANGKU_DEMO=1` | Isi data contoh dan pura-pura router tersambung (mode uji) |

## Berkas di VPS

| Path | Isi |
|---|---|
| `/opt/gerbangku-lite/app/` | Panel (server.js, public/index.html) |
| `/opt/gerbangku-lite/data.json` | Data router, port forward, pengaturan, pemakaian, statistik login |
| `/etc/ppp/chap-secrets` | Akun L2TP (ditulis panel) |
| `/etc/xl2tpd/xl2tpd.conf`, `/etc/ppp/options.xl2tpd` | Konfigurasi L2TP |
| `/etc/caddy/Caddyfile` | Domain HTTPS (ditulis panel) |
| iptables: `GKL_PRE`, `GKL_POST` (nat), `GKL_FWD` (filter) | Aturan port forward |
| iptables: `GKL_BLOCK` (raw) | IP yang diblokir manual dari panel |
| `/etc/fail2ban/jail.d/gerbangku-lite.local` | Pengaturan fail2ban SSH |
| `/etc/ssh/sshd_config.d/00-gerbangku-lite.conf` | Login SSH pakai password (sakelar di panel) |
