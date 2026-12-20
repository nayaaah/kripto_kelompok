"""
pv.py - Password Manager sederhana (replikasi untuk tugas kuliah)

Terinspirasi dari proyek "password-manager" di repositori
CarterPerez-dev/Cybersecurity-Projects (lisensi AGPL-3.0).
Versi ini ditulis ulang lebih ringkas untuk keperluan belajar dan presentasi.

Tiga ide kriptografi utama:
  1. Argon2id  : mengubah master password + salt menjadi kunci 32 byte
                 (sengaja lambat supaya tebak-tebakan password mahal).
  2. AES-256-GCM: mengenkripsi isi vault + memberi "segel" anti-ubah (tag).
  3. Estimasi entropi: mengukur kekuatan master password secara matematis
                 (konsep entropi/teori informasi) dan memperkirakan lama
                 waktu dibobol, SEBELUM password itu dipakai mengunci vault.
                 Ini bagian tambahan di luar proyek aslinya.

Cara pakai:
  python pv.py init
  python pv.py add github
  python pv.py list
  python pv.py get github
  python pv.py delete github
  python pv.py gen 24
  python pv.py change-password
  python pv.py strength      (cek kekuatan sembarang teks, tanpa vault)

Tambahkan --verbose (atau -v) di belakang perintah apa pun untuk melihat
setiap langkah Argon2id dan AES-GCM tercetak di layar. Contoh:
  python pv.py --verbose init
  python pv.py -v get github

PERINGATAN: --verbose mencetak salt, nonce, tag, dan KUNCI dalam bentuk
hex ke layar. Ini sengaja dibuat untuk demo/presentasi. JANGAN pakai
--verbose dengan vault berisi password sungguhan di depan orang lain.
"""

import argparse
import base64
import getpass
import json
import math
import os
import secrets
import string
import sys
import tempfile
import time
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---------------------------------------------------------------------------
# Konstanta
# ---------------------------------------------------------------------------
# Lokasi vault. Bisa diganti lewat variabel lingkungan PV_VAULT.
VAULT_PATH = Path(
    os.environ.get("PV_VAULT", Path.home() / ".password-vault-replika" / "vault.json")
)

SALT_BYTES = 16     # salt acak, tidak rahasia, fungsinya agar unik
NONCE_BYTES = 12    # nonce GCM, harus baru setiap kali enkripsi
KEY_BYTES = 32      # 32 byte = 256 bit -> AES-256
MIN_MASTER_LEN = 8

# Parameter Argon2id (mengikuti rekomendasi OWASP untuk pemakaian lokal)
KDF_PARAMS = {"time_cost": 3, "memory_cost": 65536, "parallelism": 4}

# Diubah jadi True oleh --verbose / -v. Dibaca oleh _jejak() di bawah.
VERBOSE = False


# ---------------------------------------------------------------------------
# Jejak (trace) - mencetak langkah kriptografi kalau VERBOSE aktif
# ---------------------------------------------------------------------------
def _jejak(judul: str, **rincian) -> None:
    """Cetak satu langkah proses ke layar, hanya kalau --verbose aktif.

    `rincian` adalah pasangan label=nilai yang ditampilkan rapi di bawah
    judul. bytes otomatis ditampilkan sebagai hex supaya terbaca.
    """
    if not VERBOSE:
        return
    print(f"\n[JEJAK] {judul}")
    for label, nilai in rincian.items():
        if isinstance(nilai, bytes):
            nilai = nilai.hex()
        print(f"        {label:<14}: {nilai}")


# ---------------------------------------------------------------------------
# Error khusus
# ---------------------------------------------------------------------------
class WrongPasswordError(Exception):
    """Password salah ATAU file diubah orang. Sengaja tidak dibedakan."""


# ---------------------------------------------------------------------------
# Lapisan kriptografi
# ---------------------------------------------------------------------------
def derive_key(master: str, salt: bytes, params: dict) -> bytes:
    """Master password + salt -> kunci 32 byte lewat Argon2id."""
    _jejak(
        "ARGON2ID - mulai menurunkan kunci dari master password",
        salt=salt,
        time_cost=params["time_cost"],
        memory_cost_kib=params["memory_cost"],
        parallelism=params["parallelism"],
    )
    mulai = time.perf_counter()
    kunci = hash_secret_raw(
        secret=master.encode("utf-8"),
        salt=salt,
        time_cost=params["time_cost"],
        memory_cost=params["memory_cost"],
        parallelism=params["parallelism"],
        hash_len=KEY_BYTES,
        type=Type.ID,  # Argon2id
    )
    durasi = time.perf_counter() - mulai
    _jejak(
        "ARGON2ID - kunci selesai dibuat",
        kunci_32_byte=kunci,
        waktu_detik=f"{durasi:.3f}",
    )
    return kunci


def encrypt(plaintext: bytes, key: bytes) -> tuple[bytes, bytes]:
    """Enkripsi dengan AES-256-GCM. Mengembalikan (nonce, ciphertext+tag)."""
    nonce = secrets.token_bytes(NONCE_BYTES)  # nonce baru tiap enkripsi!
    hasil = AESGCM(key).encrypt(nonce, plaintext, None)
    isi, tag = hasil[:-16], hasil[-16:]
    _jejak(
        "AES-256-GCM - mengenkripsi data",
        data_asli_byte=len(plaintext),
        nonce=nonce,
        ciphertext=isi,
        tag_segel=tag,
    )
    return nonce, hasil


def decrypt(ciphertext: bytes, nonce: bytes, key: bytes) -> bytes:
    """Dekripsi + cek keaslian. Gagal -> WrongPasswordError."""
    isi, tag = ciphertext[:-16], ciphertext[-16:]
    _jejak(
        "AES-256-GCM - mencoba mendekripsi",
        nonce=nonce,
        ciphertext=isi,
        tag_segel=tag,
    )
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag as exc:
        _jejak("AES-256-GCM - TAG TIDAK COCOK, ditolak")
        raise WrongPasswordError("Master password salah atau vault rusak") from exc
    _jejak("AES-256-GCM - tag cocok, data asli berhasil dibaca")
    return plaintext


# ---------------------------------------------------------------------------
# Lapisan vault (baca/tulis file)
# ---------------------------------------------------------------------------
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def save_vault(path: Path, entries: dict, master: str, salt: bytes | None = None) -> None:
    """Enkripsi seluruh entri lalu tulis ke disk secara atomik.

    Setiap save memakai nonce baru. Salt dibuat baru bila belum ada
    (vault baru) atau saat master password diganti.
    """
    salt_baru = salt is None
    salt = salt or secrets.token_bytes(SALT_BYTES)
    if salt_baru:
        _jejak("VAULT - membuat salt baru (vault baru / ganti password)", salt=salt)
    key = derive_key(master, salt, KDF_PARAMS)
    plaintext = json.dumps(entries).encode("utf-8")
    nonce, ciphertext = encrypt(plaintext, key)

    document = {
        "version": 1,
        "kdf": KDF_PARAMS,          # parameter disimpan agar vault lama tetap terbuka
        "salt": b64e(salt),
        "nonce": b64e(nonce),
        "ciphertext": b64e(ciphertext),
    }

    path.parent.mkdir(parents=True, exist_ok=True)
    # Tulis ke file sementara dulu, baru ganti nama (atomik).
    # Jika listrik mati di tengah jalan, file lama tidak rusak.
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp:
            tmp.write(json.dumps(document, indent=2))
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        if os.path.exists(tmp_name):
            os.remove(tmp_name)
        raise
    _jejak("VAULT - ditulis ke disk (tulis sementara lalu ganti nama)", path=str(path))


def load_vault(path: Path, master: str) -> tuple[dict, bytes]:
    """Baca file, turunkan kunci, dekripsi. Mengembalikan (entri, salt)."""
    document = json.loads(path.read_text(encoding="utf-8"))
    salt = b64d(document["salt"])
    _jejak("VAULT - salt dibaca dari file (tidak rahasia)", salt=salt)
    key = derive_key(master, salt, document["kdf"])
    plaintext = decrypt(b64d(document["ciphertext"]), b64d(document["nonce"]), key)
    return json.loads(plaintext), salt


# ---------------------------------------------------------------------------
# Generator password
# ---------------------------------------------------------------------------
def generate_password(length: int = 20, symbols: bool = True) -> str:
    """Password acak aman memakai modul `secrets` (BUKAN `random`)."""
    if length < 8:
        raise ValueError("Panjang minimal 8")
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        groups.append("!@#$%^&*()-_=+[]{}")
    pool = "".join(groups)

    # Pastikan minimal satu karakter dari tiap kelompok
    chars = [secrets.choice(g) for g in groups]
    chars += [secrets.choice(pool) for _ in range(length - len(chars))]
    # Acak urutan dengan secrets (bukan random.shuffle)
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


# ---------------------------------------------------------------------------
# FITUR TAMBAHAN (di luar proyek aslinya): estimasi kekuatan password
# ---------------------------------------------------------------------------
# Konsep yang dipakai: ENTROPI (teori informasi). Setiap karakter password
# dianggap dipilih acak dari satu "kumpulan karakter" (pool). Semakin besar
# pool dan semakin panjang password, semakin banyak kemungkinan kombinasi,
# dan semakin banyak kemungkinan = semakin sulit ditebak.
#
# entropi (bit) = panjang_password x log2(ukuran_pool)
#
# Ini PERKIRAAN, bukan ukuran pasti. Keterbatasannya ditulis di laporan:
# rumus ini mengasumsikan karakter dipilih acak. Password manusia yang
# "terlihat rumit" tapi sebenarnya sebuah kata kamus (mis. "Password123!")
# punya entropi SEBENARNYA jauh lebih rendah dari hasil rumus ini, karena
# penyerang bisa memakai kamus (lihat tebak_master.py).

# Waktu rata-rata Argon2id di laptop biasa untuk parameter KDF_PARAMS kami.
# Diukur langsung saat program ini dibuat (lihat lihat_proses.py). Ini
# perkiraan kasar, bukan jaminan - laptop lain bisa lebih cepat/lambat.
PERKIRAAN_DETIK_PER_TEBAKAN = 0.13

# Batas kategori kekuatan dalam bit entropi
BATAS_KEKUATAN = [
    (28, "Sangat lemah"),
    (40, "Lemah"),
    (60, "Sedang"),
    (80, "Kuat"),
    (float("inf"), "Sangat kuat"),
]


def hitung_pool_karakter(teks: str) -> int:
    """Perkirakan ukuran kumpulan karakter dari jenis karakter yang dipakai."""
    pool = 0
    if any(c.islower() for c in teks):
        pool += 26
    if any(c.isupper() for c in teks):
        pool += 26
    if any(c.isdigit() for c in teks):
        pool += 10
    if any(not c.isalnum() for c in teks):
        pool += 32  # perkiraan jumlah simbol umum di keyboard
    return pool or 1


def estimasi_entropi(teks: str) -> float:
    """Entropi perkiraan dalam bit. Lihat penjelasan di atas modul ini."""
    if not teks:
        return 0.0
    pool = hitung_pool_karakter(teks)
    return len(teks) * math.log2(pool)


def kategori_kekuatan(bit_entropi: float) -> str:
    for batas, nama in BATAS_KEKUATAN:
        if bit_entropi < batas:
            return nama
    return "Sangat kuat"


def format_durasi(detik: float) -> str:
    """Ubah detik jadi teks yang gampang dibaca, sampai skala tahun."""
    if detik < 1:
        return "kurang dari 1 detik"
    menit, jam, hari, tahun = 60, 3600, 86400, 31_557_600
    if detik < menit:
        return f"{detik:.0f} detik"
    if detik < jam:
        return f"{detik / menit:.1f} menit"
    if detik < hari:
        return f"{detik / jam:.1f} jam"
    if detik < tahun:
        return f"{detik / hari:.1f} hari"
    tahun_nilai = detik / tahun
    if tahun_nilai < 1e6:
        return f"{tahun_nilai:,.0f} tahun"
    # Angka sudah sangat besar - tampilkan dalam notasi pangkat sepuluh
    pangkat = math.floor(math.log10(tahun_nilai))
    mantissa = tahun_nilai / (10 ** pangkat)
    return f"sekitar {mantissa:.1f} x 10^{pangkat} tahun"


def laporkan_kekuatan(teks: str, label: str = "Password") -> float:
    """Cetak laporan kekuatan: entropi, kategori, dan estimasi waktu bobol.

    Mengembalikan entropi dalam bit, supaya pemanggil bisa memutuskan
    apakah perlu meminta konfirmasi tambahan (lihat ask_new_master).
    """
    bit = estimasi_entropi(teks)
    kategori = kategori_kekuatan(bit)
    # Rata-rata penyerang menemukan jawaban setelah mencoba separuh dari
    # seluruh kemungkinan (expected value dari distribusi uniform)
    jumlah_tebakan = (2 ** bit) / 2
    perkiraan_waktu = jumlah_tebakan * PERKIRAAN_DETIK_PER_TEBAKAN

    print(f"\n--- Estimasi kekuatan {label.lower()} ---")
    print(f"Panjang          : {len(teks)} karakter")
    print(f"Entropi perkiraan: {bit:.1f} bit")
    print(f"Kategori         : {kategori}")
    print(f"Jika Argon2id butuh ~{PERKIRAAN_DETIK_PER_TEBAKAN:.2f} detik/tebakan "
          f"(brute-force, tanpa pola kamus):")
    print(f"  -> perkiraan waktu dibobol: {format_durasi(perkiraan_waktu)}")
    print("Catatan: ini perkiraan kasar, bukan jaminan. Password yang memakai")
    print("kata kamus (mis. 'Password123!') jauh lebih lemah dari angka di atas,")
    print("karena penyerang bisa langsung mencoba daftar kata (lihat tebak_master.py).")
    return bit


def cmd_strength(_args) -> None:
    """Perintah `pv.py strength` - cek kekuatan sembarang teks, tanpa vault."""
    teks = getpass.getpass("Ketik teks yang mau dicek (tersembunyi): ")
    laporkan_kekuatan(teks, label="Teks")


# ---------------------------------------------------------------------------
# Antarmuka baris perintah
# ---------------------------------------------------------------------------
def ask_new_master() -> str:
    while True:
        first = getpass.getpass("Master password baru: ")
        if len(first) < MIN_MASTER_LEN:
            sys.exit(f"Minimal {MIN_MASTER_LEN} karakter.")
        second = getpass.getpass("Ulangi master password: ")
        if first != second:
            sys.exit("Password tidak sama.")

        bit = laporkan_kekuatan(first, label="Master password")
        if kategori_kekuatan(bit) in ("Sangat lemah", "Lemah"):
            jawab = input(
                "\nMaster password ini tergolong lemah. Tetap lanjutkan? (y/n): "
            ).strip().lower()
            if jawab != "y":
                print("Oke, coba ketik master password lain.\n")
                continue
        return first


def open_vault() -> tuple[dict, bytes, str]:
    if not VAULT_PATH.exists():
        sys.exit("Vault belum ada. Jalankan: python pv.py init")
    master = getpass.getpass("Master password: ")
    try:
        entries, salt = load_vault(VAULT_PATH, master)
    except WrongPasswordError:
        sys.exit("Master password salah atau vault rusak.")
    return entries, salt, master


def cmd_init(_args) -> None:
    if VAULT_PATH.exists():
        sys.exit(f"Vault sudah ada: {VAULT_PATH}")
    master = ask_new_master()
    save_vault(VAULT_PATH, {}, master)
    print(f"Vault dibuat: {VAULT_PATH}")


def cmd_add(args) -> None:
    entries, salt, master = open_vault()
    if args.name in entries and not args.force:
        sys.exit("Entri sudah ada. Pakai --force untuk menimpa.")
    username = input(f"Username untuk {args.name}: ")
    if args.generate:
        password = generate_password(args.length)
        print(f"Password acak: {password}")
    else:
        password = getpass.getpass(f"Password untuk {args.name} (tersembunyi): ")
    entries[args.name] = {
        "username": username,
        "password": password,
        "url": input("URL (opsional): ").strip(),
        "notes": input("Catatan (opsional): ").strip(),
    }
    save_vault(VAULT_PATH, entries, master, salt)
    print(f"Entri ditambahkan: {args.name}")


def cmd_get(args) -> None:
    entries, _salt, _master = open_vault()
    entry = entries.get(args.name)
    if entry is None:
        sys.exit(f"Entri tidak ditemukan: {args.name}")
    print(f"--- {args.name} ---")
    for field in ("username", "password", "url", "notes"):
        if entry.get(field):
            print(f"{field:9}: {entry[field]}")


def cmd_list(_args) -> None:
    entries, _salt, _master = open_vault()
    if not entries:
        print("Vault kosong.")
        return
    for name, entry in sorted(entries.items()):
        print(f"{name:20} {entry['username']}")


def cmd_delete(args) -> None:
    entries, salt, master = open_vault()
    if args.name not in entries:
        sys.exit(f"Entri tidak ditemukan: {args.name}")
    del entries[args.name]
    save_vault(VAULT_PATH, entries, master, salt)
    print(f"Entri dihapus: {args.name}")


def cmd_gen(args) -> None:
    print(generate_password(args.length, symbols=not args.no_symbols))


def cmd_change_password(_args) -> None:
    entries, _salt, _old = open_vault()
    new_master = ask_new_master()
    # salt=None -> salt BARU dibuat, jadi kunci benar-benar baru
    save_vault(VAULT_PATH, entries, new_master, salt=None)
    print("Master password diganti, seluruh vault dienkripsi ulang.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pv", description="Password manager (Argon2id + AES-256-GCM)"
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="tampilkan setiap langkah Argon2id dan AES-GCM (untuk demo)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="buat vault baru").set_defaults(func=cmd_init)

    p = sub.add_parser("add", help="tambah entri")
    p.add_argument("name")
    p.add_argument("-g", "--generate", action="store_true", help="buat password acak")
    p.add_argument("-n", "--length", type=int, default=20)
    p.add_argument("-f", "--force", action="store_true", help="timpa jika sudah ada")
    p.set_defaults(func=cmd_add)

    p = sub.add_parser("get", help="tampilkan satu entri")
    p.add_argument("name")
    p.set_defaults(func=cmd_get)

    sub.add_parser("list", help="daftar entri").set_defaults(func=cmd_list)

    p = sub.add_parser("delete", help="hapus entri")
    p.add_argument("name")
    p.set_defaults(func=cmd_delete)

    p = sub.add_parser("gen", help="buat password acak (tanpa vault)")
    p.add_argument("length", type=int, nargs="?", default=20)
    p.add_argument("--no-symbols", action="store_true")
    p.set_defaults(func=cmd_gen)

    sub.add_parser("change-password", help="ganti master password").set_defaults(
        func=cmd_change_password
    )

    sub.add_parser(
        "strength",
        help="cek kekuatan sembarang teks (entropi + perkiraan waktu bobol), tanpa vault",
    ).set_defaults(func=cmd_strength)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    global VERBOSE
    VERBOSE = args.verbose
    if VERBOSE:
        print("=" * 60)
        print("MODE VERBOSE AKTIF - setiap langkah kriptografi ditampilkan")
        print("(jangan pakai mode ini di depan orang dengan vault asli)")
        print("=" * 60)
    args.func(args)


if __name__ == "__main__":
    main()
