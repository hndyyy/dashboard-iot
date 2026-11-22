# Design System: HealthGuard IoT (Clinical Admin Workspace)

Dokumen ini menjadi arah desain antarmuka untuk **HealthGuard IoT**, sistem pemantauan telemetri tanda vital berbasis ESP32 dan sensor optik MAX30102 dengan sesi pengukuran berdurasi (15s, 30s, 60s) dan pencatatan riwayat per pasien.

---

## 1. Design Read, Dials, dan Arah Arsitektur

**Design Read:**
Reading this as: clinical IoT operations workspace for clinic operators and lab administrators, structured with a collapsible sidebar, breadcrumb header, top-right account settings menu, and dedicated per-patient history views, dial ENERGY 1 / RHYTHM 2 / MOTION 1.

### Tiga Dial Utama
- **ENERGY 1 (Calm):** Antarmuka operasional yang tenang dan fungsional, menggunakan palet gelap mineral-teal yang nyaman untuk sesi pemantauan lama tanpa menyorot angka BPM atau SpO2 secara berlebihan.
- **RHYTHM 2 (Consistent with intentional breaks):** Setiap halaman mengikuti tugas kerjanya sendiri (bukan kolase bento): halaman Pemantauan memakai bar kontrol sesi di atas + grafik dan panel bacaan ringkas; halaman Riwayat memakai tata letak master-detail daftar pasien di kiri dan riwayat terpilih di kanan; halaman Pasien dan Pengguna memakai formulir + tabel manajemen.
- **MOTION 1 (Functional state transitions only):** Transisi pendek pada hover, pembukaan menu dropdown, dan perpindahan sidebar mobile (`120ms..180ms ease`). Tidak ada animasi masuk beruntun, glow, atau elemen melayang.

### Prinsip Produk (Non-Bento, Terinspirasi Pola Admin Modular)
1. **Navigasi Sidebar + Breadcrumb (tanpa sub-navbar horizontal):** Mengacu pada pola ruang kerja admin seperti `nasirkhan/laravel-starter` (sidebar kiri yang dapat dilipat, top bar ringkas dengan breadcrumb dinamis, dan menu pengaturan akun di pojok kanan atas). Bar navigasi jangkar horizontal di bawah header dihapus sepenuhnya.
2. **Pemantauan proporsional (BPM dan SpO2 tidak berlebihan):** Nilai denyut nadi dan saturasi oksigen disajikan dalam daftar pembacaan yang rapi dan setara bersama status perangkat serta progres sesi, bukan kartu angka raksasa bergaya papan skor.
3. **Kriptografi bekerja diam-diam di latar belakang:** Enkripsi dan tanda tangan protokol tetap berjalan penuh di backend dan firmware, tetapi tidak ditonjolkan sebagai panel atau kolom khusus pada antarmuka operator.
4. **Riwayat terpisah dan strictly per pasien:** Riwayat dipindah ke halaman tersendiri (**Riwayat Pemeriksaan**). Daftar riwayat baru dimuat dan ditampilkan setelah operator memilih salah satu pasien.

---

## 2. Log Keputusan Satu Baris (R-31)

- **Warna:** Palet gelap `#0e191b` dengan teks `#e2ebec`, primer `#9cced5`, sekunder `#2b7a85`, dan aksen `#3ebed0` memberi keteduhan baca di ruang kerja IoT sambil menyediakan padanan mode terang terverifikasi WCAG AA.
- **Tipografi:** `Miranda Sans` (dimuat lewat Fontsource CDN dengan fallback sistem) memberi nuansa geometris hangat yang jernih untuk label, tabel, dan angka `tabular-nums` tanpa mengandalkan font default AI.
- **Layout:** Sidebar kiri + top bar dengan menu akun di pojok kanan atas memisahkan tugas harian (Pemantauan, Riwayat per Pasien, Daftar Pasien, Kelola Pengguna) sehingga setiap layar memiliki satu fokus kerja.
- **Permukaan & Radius:** Permukaan datar bertingkat dengan garis batas `1px` dan skala radius kecil (`8px` panel, `6px` tombol/input, `4px` badge status) menghindari tampilan bento dekoratif, shadow tebal, dan glassmorphism.
- **Riwayat per Pasien:** Pola master-detail mencegah pencampuran data antar-pasien dan baru menarik `/api/sessions/history?patient_id=...` serta `/api/measurements?patient_id=...` saat subjek dipilih.

---

## 3. Sistem Warna dan Kontras WCAG AA (R-25, R-29)

### 3.1 Token Referensi Utama (Mode Gelap Default + Mode Terang)

| Token | Mode Gelap (Default) | Mode Terang | Peran |
| :--- | :---: | :---: | :--- |
| `--background` | `#0e191b` | `#f2f6f7` | Kanvas utama ruang kerja |
| `--surface` | `#142326` | `#ffffff` | Panel konten, sidebar, top bar, tabel |
| `--surface-elevated` | `#1a2e32` | `#e9f0f2` | Area input, hover baris, menu dropdown |
| `--text` | `#e2ebec` | `#112022` | Teks utama, judul, angka |
| `--text-muted` | `#9ab5b9` | `#426165` | Subjudul, label, breadcrumb, timestamp |
| `--primary` | `#9cced5` | `#23646d` | Sorotan lembut, garis grafik SpO2, tautan aktif |
| `--secondary` | `#2b7a85` | `#2b7a85` | Tombol sekunder berpenekanan, indikator kanal |
| `--accent` | `#3ebed0` | `#23646d` | Aksen tunggal untuk CTA utama ("Mulai sesi") dan ring fokus |
| `--border` | `#22383d` | `#d0dfe2` | Garis pemisah struktural `1px` |
| `--border-control` | `#4a7f87` | `#567a80` | Garis tepi input, select, dan tombol (`>= 3.6:1`) |

### 3.2 Verifikasi Rasio Kontras (WCAG 2.x)
- Gelap: `#e2ebec` di `#0e191b` (`14.77:1`), `#e2ebec` di `#142326` (`13.35:1`), `#9ab5b9` di `#142326` (`7.46:1`), `#0e191b` di `#3ebed0` CTA (`8.08:1`), `#ffffff` di `#2b7a85` (`4.97:1`), `#4a7f87` border di `#142326` (`3.60:1`).
- Terang: `#112022` di `#ffffff` (`16.75:1`), `#426165` di `#ffffff` (`6.71:1`), `#ffffff` di `#23646d` CTA (`6.74:1`), `#567a80` border di `#ffffff` (`4.68:1`).
- Status klinis: Hijau (`#56d39c` gelap / `#146c48` terang), Kuning (`#ebb352` / `#855000`), Merah (`#f2788e` / `#ad1d3f`), selalu dipasangkan dengan teks status (bukan warna saja).

---

## 4. Peta Layar dan Navigasi (R-03, R-24)

1. **Sidebar Kiri (240px desktop, drawer geser di `< 1024px`):**
   - `Pemantauan`: Kontrol sesi berdurasi, grafik sinyal langsung, ringkasan pembacaan proporsional, dan ringkasan sesi terakhir.
   - `Riwayat Pemeriksaan`: Daftar pasien di kiri + panel riwayat di kanan yang kosong sampai salah satu pasien dipilih.
   - `Daftar Pasien`: Form pendaftaran pasien baru + tabel pasien dengan tautan langsung ke riwayat pasien terkait.
   - `Pengguna` (khusus peran `admin`): Manajemen akun operator dan administrator.
   - Footer sidebar menampilkan status ringkas koneksi `MQTT` dan `ESP32`.
2. **Top Bar (56px sticky):**
   - Kiri: Tombol `Menu` (mobile/tablet) atau lipat sidebar + breadcrumb dinamis (`HealthGuard / Pemantauan`).
   - Kanan atas: Menu dropdown akun & pengaturan (avatar inisial, nama, peran, sakelar **Simulator ESP32**, sakelar **Tema Terang/Gelap**, pintasan **Kelola Pengguna** untuk admin, dan **Keluar** dengan konfirmasi dua langkah).

---

## 5. Keadaan Data, Aksesibilitas, dan Performa (R-27, R-32, R-39, R-40)

- Setiap panel data (grafik, pembacaan langsung, riwayat per pasien, daftar pasien, daftar pengguna) memiliki teks Empty, Loading, dan Error yang menyebut penyebab serta langkah berikutnya.
- Semua tombol dan kontrol interaktif menggunakan elemen HTML native (`<button>`, `<a href>`, `<dialog>`), `cursor: pointer`, target sentuh `>= 44px`, `:focus-visible` kontras tinggi, penutupan dropdown/drawer/modal via `Escape`, tombol `Jeda` pada grafik langsung, serta kepatuhan penuh pada `prefers-reduced-motion: reduce`.
