# Catatan perubahan Gerbangku

Garis besar setiap versi. Panel menampilkan poin-poin ini di Pengaturan → Pembaruan.

## 0.8.2
- Menu samping: menu yang sedang dibuka kini berupa blok biru penuh dengan teks putih tebal, item menu sedikit lebih besar dan lega

## 0.8.1
- Halaman masuk ditata sama dengan aplikasi lain: logo dan nama di dalam kartu, tanpa judul, kolom isian dan tombol lebih besar; ikon mata tetap di dalam kolom Password

## 0.8.0
- Tampilan baru mengikuti sistem desain gk-ui (sama dengan VPS Guard): sidebar biru tua terkunci di kiri, header bersih, kartu KPI, tabel, terang dan gelap
- Tata letak desktop 1280 px di semua layar (layar kecil diperkecil otomatis, tanpa geser ke samping); pemilih bahasa English/Bahasa Indonesia di header dan halaman login, bawaan English
- Tambah/ubah router, ubah jalur VPN, port forwarding, dan pengaturan WireGuard kini halaman sendiri; setiap perubahan memakai pop-up konfirmasi lalu pop-up hasil
- Dashboard berisi ringkasan dari setiap halaman; kotak cari menyaring isi halaman yang sedang dibuka

## 0.7.1
- VPS Guard: keterangan di menu Aplikasi diperbarui untuk tindakan satu klik (fail2ban, blokir IP, tutup port, pembaruan keamanan)
- Melepas VPS Guard ikut menghapus aturan firewall miliknya (port ditutup, IP diblokir, penghitung)

## 0.7.0
- Aplikasi baru VPS Guard: dasbor keamanan VPS (serangan & login SSH, port terbuka ke internet, layanan, sistem)
- VPS Guard dipasang dari menu Aplikasi, dibuka di /vps/, login cukup di panel; hanya membaca, tidak mengubah server

## 0.6.8
- Logout otomatis berlaku juga saat tab aplikasi (NOC, ACS, dll.) dibiarkan terbuka: polling latar belakang aplikasi tidak lagi memperpanjang sesi; aktivitas nyata di aplikasi tetap dihitung
- Halaman aplikasi ikut keluar (dimuat ulang ke login) begitu sesi panel berakhir
- Aplikasi di subdomain kini ikut logout bila panel logout atau kedaluwarsa
- WebSocket aplikasi tidak lagi menerima cookie sesi panel

## 0.6.7
- Kesehatan VPS: NOC Monitor, ACS-Pro, dan ACS TR-069 tidak lagi salah terbaca "layanan mati" (nama layanan diperiksa dengan benar)

## 0.6.6
- Daftar router: IP publik ISP tiap router (WireGuard, L2TP, dan ZeroTier), bisa dicari
- Status router di daftar cukup titik di samping nama

## 0.6.5
- WireGuard: kolom IP publik ISP tiap router dan perangkat (dari endpoint WireGuard), bisa disalin
- Status tersambung menjadi titik di samping nama

## 0.6.4
- NOC Monitor: router panel dipilih dari daftar saat Tambah router (tidak lagi masuk otomatis)

## 0.6.3
- Petunjuk NOC Monitor: cukup hidupkan SNMP di MikroTik (/snmp set enabled=yes), tanpa script

## 0.6.2
- Pilihan IP virtual menandai subnet yang sudah dipakai router lain ("— dipakai NAMA") dan tidak bisa dipilih

## 0.6.1
- Kartu aplikasi hanya menampilkan "Pembaruan tersedia" dan versinya; rincian perubahan tampil saat Perbarui diklik
- Rincian perubahan tidak lagi terpotong di tengah kalimat

## 0.6.0
- Aplikasi NOC Monitor: monitoring router (SNMP, latensi, alert) lewat VPN, tanpa port forwarding
- Router di panel otomatis dipantau NOC dan ikut terhapus bila dihapus di panel; login cukup di panel
- Script SNMP MikroTik disediakan di NOC (Pengaturan › Router › Edit)

## 0.5.2
- ACS TR-069 kini memakai patch IP virtual seperti ACS-Pro: Summon ke ONT di belakang NETMAP berjalan, rentang IP virtual diatur panel otomatis

## 0.5.1
- Aplikasi ACS TR-069 (GenieACS asli, tanpa modifikasi) sebagai alternatif ACS-Pro
- ACS-Pro dan ACS TR-069 tidak bisa dipasang bersamaan; melepas salah satunya membersihkan layanan GenieACS agar yang lain bisa dipasang
- GenieACS yang dipasang di luar panel tidak ditimpa

## 0.5.0
- Aplikasi ACS-Pro (GenieACS) bisa dipasang dari menu Aplikasi: MongoDB, GenieACS ber-patch IP virtual, konfigurasi siap pakai
- Rentang IP virtual untuk Summon diisi panel otomatis; ONT menghubungi ACS lewat VPN (port CWMP dibuka hanya untuk jaringan panel)
- UI GenieACS dibuka di alamat panel (/acs/) dan langsung masuk setelah login panel, tanpa login kedua

## 0.4.24
- Tulisan hak cipta di bawah menu dipersingkat menjadi "© suwazed"

## 0.4.23
- Kartu Server L2TP lebih ringkas: keterangan port firewall provider dihapus

## 0.4.22
- Bagian bawah menu panel menampilkan "Copyright © suwazed" (tidak ikut berubah saat nama panel diganti)
- Lisensi Gerbangku 1.1: tulisan hak cipta di panel tidak boleh dihapus, disembunyikan, atau diubah

## 0.4.21
- Port forwarding bisa diubah (ikon pensil): protokol, port, tujuan, dan "Hanya dari IP" tanpa hapus-buat ulang; port publik tetap sama bila tidak diganti

## 0.4.20
- Lisensi berganti ke Lisensi Gerbangku 1.0: gratis dipakai siapa pun (termasuk untuk usaha sendiri), tidak boleh dijual atau dijadikan layanan berbayar tanpa izin

## 0.4.19
- Port forwarding: pilihan protokol TCP, UDP, atau TCP + UDP, dan layanan SNMP (UDP 161)
- Port forwarding bisa dibatasi "Hanya dari IP" tertentu, misalnya server pemantau

## 0.4.18
- Gerbang login aplikasi: aplikasi yang mendukungnya hanya bisa dibuka setelah login panel, lalu otomatis kembali ke aplikasi; halaman publik (portal pelanggan, callback) tetap terbuka
- Aplikasi menerima tanda login dari panel sehingga tidak perlu login dua kali; cookie panel tidak diteruskan ke aplikasi
- Dokumen kontrak aplikasi: docs/kontrak-aplikasi.md

## 0.4.17
- Kartu Server L2TP lebih ringkas: baris pool L2TP manual disembunyikan

## 0.4.16
- Kartu Server L2TP: "Terpakai" menghitung semua router (L2TP, WireGuard, ZeroTier) karena IP router dipakai bersama; label IP router dan pool L2TP manual diperjelas

## 0.4.15
- WireGuard mendeteksi port UDP yang diblokir firewall provider VPS: bila belum ada paket sampai sama sekali, panel memberi peringatan dan tautan ganti port
- Tes koneksi membedakan port diblokir dan kunci router yang tidak cocok
- Port WireGuard boleh 443 (UDP); keterangan panjang di kartu server dihapus

## 0.4.14
- Halaman WireGuard didesain ulang seperti halaman L2TP: ringkasan angka di atas, satu kartu server, lalu tabel anggota
- Tombol Pengaturan, Muat ulang, dan Tambah di kanan atas; kartu firewall dan tombol terpisah digabung ke kartu server
- Tabel anggota diurutkan: router terputus lebih dulu, lalu tersambung, lalu menunggu

## 0.4.13
- Halaman WireGuard: satu tombol Tambah untuk router MikroTik atau perangkat (HP, laptop, PC)
- Router dan perangkat dalam satu tabel Anggota WireGuard, dengan kolom jenis, IP VPN, dan IP virtual
- Baris perangkat punya tombol QR dan unduh .conf langsung dari tabel

## 0.4.12
- Ganti jalur VPN lewat form Ubah router sekarang langsung menampilkan script jalur baru, sama seperti menu Ubah jalur VPN
- Ubah subnet atau NETMAP juga langsung menampilkan script terbaru untuk ditempel

## 0.4.11
- Teks GenieACS, URL ACS, dan Summon di panel inti hanya muncul bila GenieACS terpasang; selebihnya memakai bahasa umum (VPN, LAN, aplikasi)
- Subdomain GenieACS di Domain & HTTPS hanya ditawarkan bila GenieACS terpasang
- README: akses antar router dan pemasangan ulang script sekali tempel

## 0.4.10
- Pengaturan → Jaringan: tombol Akses antar router (bawaan diizinkan); mematikannya hanya mengubah firewall VPS, script MikroTik tidak berubah
- Perangkat WireGuard (HP/laptop) tetap bisa membuka semua router

## 0.4.9
- Ringkasan Tes koneksi sesuai yang dites: MikroTik dan perangkat LAN bisa diremote lewat VPN; GenieACS hanya disebut bila aplikasinya terpasang

## 0.4.8
- Script MikroTik lebih ringkas: keterangan satu baris, pengecekan bentrok dan hapus pengaturan lama dipersingkat
- Pesan selesai menyebut nama router: "Gerbangku: <router> terpasang (<jalur>)"
- Script hapus router ikut diringkas

## 0.4.7
- Router WireGuard: alamat VPN memakai ukuran blok (misalnya 10.20.255.10/16), route ke blok dibuat otomatis oleh RouterOS (dinamis), tanpa route static
- Router L2TP dan ZeroTier tetap memakai satu route static berkomentar
- Script MikroTik ikut menghapus alamat IP berkomentar router itu sebelum memasang ulang; alamat VPN lama yang tertinggal setelah interface dihapus (tampil sebagai *nomor) tidak lagi dianggap bentrok
- Perbaikan: router yang pindah dari WireGuard ke L2TP tidak membalas tes "Respons MikroTik" karena route lama di wg0 masih ada di VPS; route lama sekarang dibersihkan otomatis
- Nama router dan nama panel yang berisi tanda kutip, $, \ atau baris baru tidak lagi merusak script MikroTik
- Router WireGuard yang sudah terpasang tetap berjalan; pasang ulang script bila ingin memakai route otomatis

## 0.4.6
- Perbaikan: script MikroTik gagal di RouterOS 7 dengan pesan "expected end of command" pada baris hapus interface, sehingga sisa script berjalan tanpa komentar
- Interface VPN lama dihapus per menu (l2tp-client, wireguard, zerotier); router tanpa menu wireguard/zerotier tetap aman
- Script hapus router ikut diperbaiki

## 0.4.5
- Setiap router memakai satu komentar sendiri di MikroTik: gerbangku-<nama router>, misalnya gerbangku-router1
- Hapus persis komentar router itu: /interface, route, NAT, dan firewall masing-masing satu baris, tanpa memilih jenis VPN
- Ganti jalur VPN cukup satu script; jalur lama ikut terhapus

## 0.4.4
- Komentar aturan MikroTik per jenis: gerbangku-vpn, gerbangku-route, gerbangku-netmap, gerbangku-input
- Hapus tetap satu baris per menu dengan pencarian komentar berawalan "gerbangku"

## 0.4.3
- Script MikroTik dipersingkat (sekitar 20 baris), semua aturan memakai komentar tetap "gerbangku"
- Hapus pengaturan cukup satu baris per menu, tidak bergantung nama panel atau jalur VPN
- Script hapus tetap membersihkan sisa versi lama (nama interface dan komentar lama)

## 0.4.2
- Script MikroTik selalu menambah satu aturan firewall: izinkan input dari interface VPN, di urutan paling atas
- Tidak perlu deteksi firewall lagi; router dengan firewall apa pun tetap bisa diremote lewat VPN

## 0.4.1
- Script MikroTik tidak lagi memasukkan interface VPN ke interface list LAN
- Hanya router dengan firewall bawaan (drop input dari selain LAN) yang diberi satu aturan izin input dari interface VPN; router lain tidak diubah

## 0.4.0
- Satu pengaturan jaringan: IP virtual dari awal blok, jaringan VPN otomatis dari akhir blok (contoh 10.11.0.0/16 → VPN 10.11.255.0/24)
- MikroTik cukup satu route untuk VPN dan IP virtual; script juga memeriksa bentrok jaringan VPN
- Daftar IP virtual di form router dijelaskan: ukurannya mengikuti subnet LAN
- Panel lama dipindah otomatis ke jaringan VPN baru; pasang ulang script di router dan scan ulang QR perangkat

## 0.3.0
- Perangkat WireGuard (HP, laptop, PC): scan QR atau unduh .conf, hanya untuk remote, bisa membuka semua router
- Opsi NETMAP per router: matikan bila hanya routernya yang perlu diremote
- Jaringan VPN dibagi: router, perangkat WireGuard, lalu pool dinamis L2TP
- Mode English diterjemahkan di seluruh tampilan panel

## 0.2.0
- Rentang IP virtual dipilih dari daftar (kelas A/B/C atau custom, 16 sampai 254 router), di wizard dan Pengaturan → Jaringan
- Rentang yang bentrok dengan jaringan VPS, jaringan VPN, atau LAN router ditolak; script MikroTik juga memeriksa dan berhenti dengan pesan GAGAL
- WireGuard dan L2TP memakai satu jaringan VPN, router bisa saling menjangkau lewat IP virtual
- Script MikroTik baru (interface gbk-l2tp / gbk-wg): pasang ulang script di router yang sudah ada

## 0.1.0
- Panel berganti nama menjadi Gerbangku, repo baru berlisensi MIT
- WireGuard dan L2TP/IPsec dipasang sejak awal; jaringan VPN bawaan 172.21.21.0/24
- GenieACS keluar dari instalasi bawaan; menu Add-on menjadi Aplikasi, ZeroTier dipasang dari sana
- Pilihan bahasa Indonesia / English di wizard dan Pengaturan
