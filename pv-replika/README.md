# Password Manager (Replikasi)

Password manager terenkripsi berbasis terminal.
Argon2id (turunan kunci) + AES-256-GCM (enkripsi dan anti-ubah).

Terinspirasi dari proyek `password-manager` di repositori
CarterPerez-dev/Cybersecurity-Projects (AGPL-3.0). Ditulis ulang ringkas untuk
tugas kuliah.

## Persyaratan
- Python 3.10 atau lebih baru (cek: `python --version`)

## Cara menjalankan (Windows)
1. Ekstrak ZIP ini.
2. Klik dua kali `setup.bat` (cukup sekali).
3. Klik dua kali `demo.bat`, terminal akan terbuka.
4. Di terminal itu ketik: `python pv.py init`

## Cara menjalankan (manual / Mac / Linux)
```
python -m venv .venv
.venv\Scripts\activate        (Mac/Linux: source .venv/bin/activate)
pip install -r requirements.txt
python pv.py --help
```

## Perintah
| Perintah | Fungsi |
|----------|--------|
| `python pv.py init` | Buat vault baru |
| `python pv.py add NAMA` | Tambah entri (`-g` untuk password acak) |
| `python pv.py list` | Daftar entri |
| `python pv.py get NAMA` | Tampilkan satu entri |
| `python pv.py delete NAMA` | Hapus entri |
| `python pv.py gen 24` | Buat password acak tanpa vault |
| `python pv.py change-password` | Ganti master password |
| `python pv.py -v <perintah>` | Perintah apa pun, ditambah jejak Argon2id/AES-GCM di layar |
| `python lihat_proses.py` | Demo satu arah: lihat kunci, nonce, ciphertext, tag dari satu password |
| `python tebak_master.py` | Mencoba menebak master password vault sendiri (dictionary attack) |
| `python tebak_master.py --brute 4` | Brute-force semua kombinasi sampai panjang 4 (demo kecepatan tebak) |
| `python pv.py strength` | Cek kekuatan sembarang teks (entropi + perkiraan waktu bobol) |

Vault tersimpan di folder `.password-vault-replika` di folder home.
Untuk memakai lokasi lain, atur variabel lingkungan `PV_VAULT`.

## Urutan demo
1. `python pv.py gen 24`
2. `python pv.py init`
3. `python pv.py add github`
4. `python pv.py list` lalu `python pv.py get github`
5. Buka `vault.json`, isinya acak (terenkripsi)
6. Coba master password yang salah, ditolak

## Alur kerja
master password + salt -> Argon2id -> kunci 32 byte -> AES-256-GCM -> vault.json

## Fitur tambahan: estimasi kekuatan password (orisinalitas)
Proyek aslinya di Cybersecurity-Projects TIDAK punya fitur ini. Kami
menambahkannya supaya proyek tidak sekadar menyalin, dan supaya materi
entropi/teori informasi (salah satu konsep di mata kuliah) ikut dipakai.

- Saat `init` atau `change-password`, program langsung menghitung **entropi**
  master password (dalam bit), lalu memperkirakan berapa lama waktu yang
  dibutuhkan untuk membobolnya lewat brute-force murni (tanpa kamus),
  berdasarkan kecepatan Argon2id di proyek ini (~0,13 detik/tebakan).
- Kalau tergolong "Lemah" atau "Sangat lemah", program bertanya dulu
  apakah mau tetap dipakai atau ganti password lain.
- `python pv.py strength` mengecek sembarang teks tanpa perlu vault.
- **Keterbatasan yang kami sadari dan tulis di laporan:** rumus ini
  mengasumsikan karakter dipilih acak. Password seperti `Password123!`
  terlihat "kompleks" menurut rumus ini, padahal sebenarnya lemah karena
  mengandung kata kamus. Itu sebabnya kami juga punya `tebak_master.py`
  yang membuktikan kata kamus tetap bisa ditebak walau terlihat rumit.

## Mode verbose dan demo penebak password
- `-v`/`--verbose` di depan perintah apa pun mencetak salt, nonce, kunci (hex),
  ciphertext, dan tag ke layar. Dipakai untuk menjelaskan prosesnya, BUKAN
  untuk dipakai di depan orang lain dengan vault berisi password asli.
- `tebak_master.py` mencoba menebak master password vault sendiri, lewat
  daftar kata umum (dictionary attack) atau brute-force huruf+angka. Karena
  tiap percobaan harus lewat Argon2id dulu, tiap tebakan makan waktu
  ~0,1-0,2 detik — jauh lebih lambat dibanding menebak hash biasa.
  Pakai HANYA pada vault milikmu sendiri, untuk demo di kelas.
