# Gerbangku

**VPN hub untuk banyak MikroTik.** Semua router tersambung ke satu VPS lewat WireGuard atau L2TP/IPsec, sehingga router dan perangkat di belakangnya (ONT, OLT, AP, CCTV) bisa diremote dari mana saja, walaupun router berada di balik NAT, CGNAT, atau Starlink, dan walaupun subnet LAN semua lokasi sama.

Aplikasi tambahan (GenieACS/ACSPro, billing, ZeroTier, dan lainnya) dipasang terpisah dari menu **Aplikasi** dan memakai jaringan yang sama.

> Versi 0.x masih dalam pengembangan. Rencana lengkap ada di bagian [Rencana](#rencana).

## Fitur inti

- **Dua jalur VPN bawaan:** WireGuard (RouterOS v7) dan L2TP/IPsec (RouterOS v6 dan v7). Script MikroTik dibuat panel, tinggal tempel.
- **IP virtual (NETMAP):** subnet LAN di semua router boleh sama (mis. semuanya `192.168.1.0/24`). Tiap router mendapat subnet IP virtual dari satu rentang yang dipilih di wizard (23 pilihan kelas A/B/C atau custom, 16 sampai 254 router). Panel menolak rentang yang bentrok dengan jaringan VPS, jaringan VPN, atau LAN router, dan script MikroTik memeriksa ulang di router sebelum mengubah apa pun.
- **Perangkat WireGuard (HP, laptop, PC):** tambah perangkat di menu WireGuard, scan QR di aplikasi WireGuard. Hanya lalu lintas remote yang lewat VPS; setelah tersambung semua router bisa dibuka lewat IP VPN atau IP virtual.
- **Opsi NETMAP per router:** matikan bila hanya MikroTik-nya yang perlu diremote.
- **Akses antar router:** perangkat di LAN satu router bisa membuka IP virtual router lain lewat VPS, seperti ZeroTier tapi tanpa aplikasi di tiap perangkat. Bisa dimatikan di Pengaturan → Jaringan (hanya mengubah firewall VPS).
- **Script MikroTik aman dijalankan ulang:** semua aturan memakai satu komentar per router (`gerbangku-<router>`), jadi pasang ulang, pindah jalur WireGuard ↔ L2TP, atau hapus router cukup sekali tempel.
- **Satu pengaturan jaringan:** IP virtual diambil dari awal blok dan jaringan VPN dari akhir blok yang sama (bawaan `10.11.0.0/16`: IP virtual `10.11.0.0/19`, VPN `10.11.255.0/24`). MikroTik cukup satu route (WireGuard: route otomatis dari alamat VPN; L2TP/ZeroTier: satu route static), dan router bisa saling menjangkau lewat VPS.
- **Remote dari mana saja:** port forwarding Winbox/WebFig/perangkat lewat IP publik atau domain VPS, dengan tes koneksi per router.
- **Pemantauan:** status tersambung/terputus, riwayat uptime, kesehatan VPS, notifikasi Telegram.
- **Panel web:** domain + HTTPS (Cloudflare), log aktivitas, logout otomatis, blokir salah password, pembaruan dari GitHub dengan catatan perubahan.
- **Pilihan bahasa:** Indonesia dan English (terjemahan English dilengkapi bertahap).

## Pemasangan

VPS **Ubuntu 20.04/22.04/24.04** atau **Debian 11/12**, KVM (bukan OpenVZ/LXC), x86_64 atau arm64. Login sebagai root:

```bash
curl -fsSL https://raw.githubusercontent.com/suwazed-cmyk/gerbangku/main/install.sh | bash
```

atau dari clone repo:

```bash
git clone https://github.com/suwazed-cmyk/gerbangku.git
cd gerbangku
bash install.sh
```

Yang dipasang (semua dari sumber resmi):

| Komponen | Sumber | Catatan |
|---|---|---|
| VPN L2TP/IPsec | paket Ubuntu/Debian: `xl2tpd`, `strongswan` | PSK acak, jaringan VPN bawaan `10.11.255.0/24` (akhir blok IP virtual) |
| VPN WireGuard | paket Ubuntu/Debian: `wireguard-tools` | kunci VPS dibuat otomatis saat panel menyala |
| Node.js 22 | rilis resmi `nodejs.org`, dicek SHA256 | dipasang ke `/usr/local` |
| Panel Gerbangku | repo ini | layanan `gerbangku`, data di `/opt/gerbangku` |

Setelah selesai, buka alamat panel yang ditampilkan di browser. **Wizard pemasangan awal** muncul sekali:

1. **Bahasa**, **nama panel**, dan **zona waktu**.
2. **Password admin** (dibuat sendiri, minimal 8 karakter).
3. **Jaringan**: pilih blok IP virtual dan jumlah router (bawaan `10.11.0.0`, 32 router). Jaringan VPN otomatis diambil dari akhir blok. Tentukan sekarang; mengganti belakangan berarti semua script router dipasang ulang.
4. Selesai, lalu masuk dengan password yang baru dibuat.

Ringkasan alamat dan PSK juga disimpan di `/root/gerbangku-info.txt` (hanya root).

### Port di firewall provider VPS

| Port | Untuk |
|---|---|
| 22/tcp | SSH |
| 500, 4500, 1701/udp | L2TP/IPsec |
| 51820/udp | WireGuard (bisa diganti di panel) |
| 80, 443, 8088/tcp | Panel (8088 cadangan) |
| 20001–20999/tcp | Port forwarding router |
| 62000–62999/tcp | Web ONT lewat aplikasi ACS-Pro |

## Aplikasi

Dipasang dan dilepas dari menu **Aplikasi** di panel. Setiap aplikasi punya repo dan lisensinya sendiri. Aplikasi yang mengikuti [kontrak aplikasi](docs/kontrak-aplikasi.md) cukup login sekali di panel: membuka aplikasi tanpa login panel diarahkan ke halaman login panel dulu, kecuali halaman publiknya (misalnya portal pelanggan).

| Aplikasi | Keterangan |
|---|---|
| ZeroTier | Jalur VPN tambahan untuk RouterOS v7 ARM/ARM64, controller di VPS. Controller ZeroTier gratis untuk non-komersial; pemakaian usaha perlu lisensi dari ZeroTier, Inc. |
| Bilingku | Billing PPPoE & hotspot MikroTik ([repo](https://github.com/suwazed-cmyk/bilingku), GPL-2.0) |
| ACS-Pro (GenieACS) | ACS TR-069 untuk ONT dengan patch IP virtual: Summon lewat NETMAP, rentang diatur panel, ONT melapor lewat VPN, login cukup di panel ([repo](https://github.com/suwazed-cmyk/acspro), AGPL-3.0). Butuh Ubuntu 22.04/24.04 atau Debian 12 |
| ACS TR-069 (GenieACS asli) | GenieACS asli (UI bawaan) dengan patch IP virtual, alternatif ACS-Pro ([repo](https://github.com/suwazed-cmyk/acs-tr069)). Tidak bisa dipasang bersamaan dengan ACS-Pro |
| NOC Monitor | Monitoring router MikroTik (SNMP, latensi, alert Telegram) lewat VPN; router dari panel dipilih dari daftar ([repo](https://github.com/suwazed-cmyk/noc-monitoring)) |

## Perintah di VPS

```bash
bash cek.sh                        # tes semua layanan
bash ringkasan.sh                  # alamat panel, PSK, port
bash install-panel.sh password     # ganti password admin panel
bash bersihkan.sh                  # hapus port forwarding atau panel + akun VPN
```

Pembaruan panel: **Pengaturan → Pembaruan** (git pull lalu pasang ulang panel), atau manual:

```bash
cd /root/gerbangku && git pull && bash install-panel.sh
```

## Isi repo

| Berkas | Isi |
|---|---|
| `install.sh` | Installer satu perintah (L2TP, WireGuard, Node.js, panel) |
| `install-panel.sh` | Memasang/memperbarui panel dari folder `panel/` |
| `panel/server.js` | Server panel (Node.js, tanpa dependensi tambahan) |
| `panel/public/index.html` | Tampilan panel |
| `cek.sh`, `ringkasan.sh`, `bersihkan.sh` | Alat bantu di VPS |
| `docs/kontrak-aplikasi.md` | Aturan untuk aplikasi tambahan (mode add-on, login lewat panel, API panel) |

## Rencana

| Versi | Isi |
|---|---|
| 0.1.0 | Fondasi: nama Gerbangku, WireGuard + L2TP bawaan, GenieACS keluar dari inti, ZeroTier jadi aplikasi, pilihan bahasa |
| 0.2.0 | Rentang IP virtual dari daftar pilihan, cek bentrok di VPS dan di MikroTik, satu jaringan VPN untuk WireGuard + L2TP, script MikroTik baru |
| 0.3.0 | Perangkat WireGuard dengan QR, opsi NETMAP per router, terjemahan English di seluruh panel |
| 0.4.0 | Satu pengaturan jaringan: jaringan VPN dari akhir blok IP virtual, satu route di MikroTik |
| 0.5.0 | Aplikasi ACSPro dan GenieACS (pilih salah satu), port otomatis, hapus total + cadangan, penerjemah NETMAP untuk Summon |
| 0.6.0 | Cara pasang satu baris, grafik ping/latensi, backup konfigurasi MikroTik (opsional), backup/restore data panel |
| 0.7.0 | Jalur SSTP, IKEv2, dan OpenVPN (saklar), panduan per perangkat |
| 1.0.0 | Stabil |

## Lisensi

Kode di repo ini memakai **Lisensi Gerbangku 1.1** (lihat `LICENSE`): **gratis dipakai siapa pun**, termasuk ISP dan RT-RW Net untuk usahanya sendiri, boleh diubah dan dibagikan gratis, tetapi **tidak boleh dijual**, disewakan, atau dijadikan layanan/paket berbayar tanpa izin tertulis pemilik. Tulisan **"© suwazed"** di bagian bawah menu panel tidak boleh dihapus, disembunyikan, atau diubah.

Versi sampai v0.4.19 tetap berlisensi MIT bagi yang sudah memperolehnya.

Komponen pihak ketiga:

- Font **Plus Jakarta Sans** (Tokotype), SIL Open Font License 1.1, disertakan di `panel/public/index.html`.
- **QR Code Generator for JavaScript** (Kazuhiko Arase), MIT, disertakan di `panel/public/index.html`.
- Software yang dipasang installer memakai lisensinya masing-masing dan tidak disertakan di repo ini: xl2tpd dan strongSwan (GPL-2.0), WireGuard (GPL-2.0), Node.js (MIT). Aplikasi dari menu Aplikasi juga memakai lisensinya sendiri.

MikroTik, RouterOS, WireGuard, ZeroTier, dan GenieACS adalah merek dagang pemiliknya masing-masing.
