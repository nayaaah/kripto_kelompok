"""
tebak_master.py - Mencoba menebak master password vault SENDIRI

Tujuan: menunjukkan di depan kelas bahwa Argon2id membuat tiap tebakan
lambat, jadi mencari master password dengan coba-coba makan waktu lama
walau komputernya cuma laptop biasa.

ATURAN PAKAI (penting, baca dulu):
  - Skrip ini HANYA boleh dipakai ke vault milikmu sendiri, untuk demo.
  - Jangan pernah dipakai untuk mencoba membuka vault/akun milik orang lain.
  - Secara default skrip ini mencoba daftar kata di bawah (dictionary
    attack). Ada juga mode brute-force penuh, tapi itu memang dibuat
    lambat sekali SENGAJA, supaya kelihatan betapa mahalnya menebak.

Cara pakai:
  python tebak_master.py                body coba daftar kata umum
  python tebak_master.py --brute 4      body coba SEMUA kombinasi huruf
                                        kecil+angka sampai panjang 4
                                        (jangan lebih dari 4-5, akan lama)
"""

import argparse
import itertools
import string
import sys
import time
from pathlib import Path

import pv

# ---------------------------------------------------------------------------
# Daftar tebakan umum untuk dictionary attack
# (kata-kata yang sering dipakai orang sebagai password - BUKAN password
#  acak buatan program; ini contoh kebiasaan buruk manusia)
# ---------------------------------------------------------------------------
KAMUS_UMUM = [
    "password", "password1", "password123",
    "12345678", "123456789", "qwerty123",
    "letmein1", "admin123", "iloveyou",
    "contoh-master-123",  # contoh yang dipakai di percobaan sebelumnya
    "masterpass123",
    "indonesia1", "palembang1", "mahasiswa1",
]


def muat_vault(path: Path) -> dict:
    if not path.exists():
        sys.exit(f"Vault tidak ditemukan: {path}")
    import json
    return json.loads(path.read_text(encoding="utf-8"))


def coba_satu(document: dict, tebakan: str) -> tuple[bool, float]:
    """Coba satu tebakan. Mengembalikan (berhasil?, waktu_detik)."""
    salt = pv.b64d(document["salt"])
    mulai = time.perf_counter()
    kunci = pv.derive_key(tebakan, salt, document["kdf"])
    try:
        pv.decrypt(pv.b64d(document["ciphertext"]), pv.b64d(document["nonce"]), kunci)
        berhasil = True
    except pv.WrongPasswordError:
        berhasil = False
    durasi = time.perf_counter() - mulai
    return berhasil, durasi


def dictionary_attack(document: dict, daftar: list[str]) -> None:
    print(f"Mencoba {len(daftar)} kata dari kamus umum...")
    print(f"{'tebakan':<22} {'hasil':<10} waktu")
    print("-" * 46)
    mulai_total = time.perf_counter()
    for kata in daftar:
        berhasil, durasi = coba_satu(document, kata)
        status = "KETEMU!" if berhasil else "salah"
        print(f"{kata:<22} {status:<10} {durasi:.2f} detik")
        if berhasil:
            total = time.perf_counter() - mulai_total
            print(f"\nMaster password ditemukan: {kata!r}")
            print(f"Waktu total: {total:.1f} detik ({len(daftar)} percobaan)")
            return
    total = time.perf_counter() - mulai_total
    print(f"\nTidak ketemu di kamus ini. Waktu habis: {total:.1f} detik "
          f"untuk {len(daftar)} percobaan.")
    print("Artinya: password-nya tidak ada dalam daftar kata umum ini.")


def brute_force(document: dict, panjang_maks: int) -> None:
    pool = string.ascii_lowercase + string.digits  # 36 karakter
    print(f"Brute-force: semua kombinasi huruf kecil + angka, "
          f"panjang 1 sampai {panjang_maks}")
    print(f"Jumlah kemungkinan pola: {sum(len(pool) ** n for n in range(1, panjang_maks + 1)):,}")
    print("(ingat: tiap SATU percobaan sudah lambat karena Argon2id)\n")

    dicoba = 0
    mulai_total = time.perf_counter()
    for panjang in range(1, panjang_maks + 1):
        for kombinasi in itertools.product(pool, repeat=panjang):
            tebakan = "".join(kombinasi)
            dicoba += 1
            berhasil, durasi = coba_satu(document, tebakan)
            if dicoba % 5 == 0 or berhasil:
                print(f"  percobaan ke-{dicoba:<6} tebakan={tebakan!r:<10} "
                      f"{durasi:.2f} detik/percobaan")
            if berhasil:
                total = time.perf_counter() - mulai_total
                print(f"\nMaster password ditemukan: {tebakan!r}")
                print(f"Waktu total: {total:.1f} detik untuk {dicoba} percobaan")
                return
    total = time.perf_counter() - mulai_total
    print(f"\nTidak ketemu sampai panjang {panjang_maks}. "
          f"{dicoba} percobaan dalam {total:.1f} detik "
          f"(rata-rata {total / max(dicoba, 1):.2f} detik/percobaan).")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--vault", default=str(pv.VAULT_PATH), help="path ke vault.json"
    )
    parser.add_argument(
        "--brute", type=int, metavar="PANJANG",
        help="pakai brute-force sampai panjang ini, bukan dictionary attack",
    )
    args = parser.parse_args()

    document = muat_vault(Path(args.vault))
    print(f"Vault     : {args.vault}")
    print(f"Parameter : {document['kdf']}  <- ini yang membuat tiap percobaan lambat\n")

    if args.brute:
        if args.brute > 5:
            sys.exit("Demi waktu demo, batasi --brute sampai 5 saja.")
        brute_force(document, args.brute)
    else:
        dictionary_attack(document, KAMUS_UMUM)


if __name__ == "__main__":
    main()
