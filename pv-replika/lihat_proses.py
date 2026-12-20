"""
lihat_proses.py - Memperlihatkan Argon2id dan AES-256-GCM langkah demi langkah

Skrip ini HANYA untuk demo/belajar. Program asli (pv.py) tidak pernah
menampilkan kunci. Jalankan:  python lihat_proses.py
"""

import getpass
import secrets
import time

import pv

CONTOH = b'{"github": {"username": "alice", "password": "rahasia123"}}'


def hexs(data: bytes) -> str:
    return data.hex()


def judul(teks: str) -> None:
    print("\n" + "=" * 64)
    print(teks)
    print("=" * 64)


master = getpass.getpass("Ketik master password (tidak tampil di layar): ")
if not master:
    raise SystemExit("Master password tidak boleh kosong.")

# ---------------------------------------------------------------- Argon2id
judul("LANGKAH 1 - Argon2id: master password + salt -> kunci")
salt = secrets.token_bytes(pv.SALT_BYTES)
print(f"Master password : {'*' * len(master)}  ({len(master)} karakter)")
print(f"Salt (acak)     : {hexs(salt)}")
print(f"Parameter       : memori {pv.KDF_PARAMS['memory_cost'] // 1024} MiB, "
      f"{pv.KDF_PARAMS['time_cost']} putaran, {pv.KDF_PARAMS['parallelism']} jalur")

mulai = time.time()
kunci = pv.derive_key(master, salt, pv.KDF_PARAMS)
durasi = time.time() - mulai
print(f"Kunci 32 byte   : {hexs(kunci)}")
print(f"Waktu           : {durasi:.2f} detik (sengaja lambat)")

judul("LANGKAH 2 - Bukti: apa yang mengubah kunci?")
sama = pv.derive_key(master, salt, pv.KDF_PARAMS)
print(f"Password sama + salt sama   -> kunci sama?   {sama == kunci}")
salt2 = secrets.token_bytes(pv.SALT_BYTES)
print(f"Password sama + salt beda   -> kunci sama?   "
      f"{pv.derive_key(master, salt2, pv.KDF_PARAMS) == kunci}")
print(f"Password beda + salt sama   -> kunci sama?   "
      f"{pv.derive_key(master + 'x', salt, pv.KDF_PARAMS) == kunci}")

# ---------------------------------------------------------------- AES-GCM
judul("LANGKAH 3 - AES-256-GCM: mengunci data dengan kunci tadi")
print(f"Data asli       : {CONTOH.decode()}")
nonce, hasil = pv.encrypt(CONTOH, kunci)
isi, tag = hasil[:-16], hasil[-16:]
print(f"Nonce (12 byte) : {hexs(nonce)}")
print(f"Ciphertext      : {hexs(isi)}")
print(f"Tag (16 byte)   : {hexs(tag)}   <- segel anti-ubah")

judul("LANGKAH 4 - Data yang sama dienkripsi dua kali")
nonce_b, hasil_b = pv.encrypt(CONTOH, kunci)
print(f"Nonce kedua     : {hexs(nonce_b)}")
print(f"Hasil sama dengan yang pertama?  {hasil_b == hasil}   (nonce baru -> hasil beda)")

judul("LANGKAH 5 - Dekripsi")
print(f"Kunci benar     : {pv.decrypt(hasil, nonce, kunci).decode()}")

salah = pv.derive_key(master + "x", salt, pv.KDF_PARAMS)
try:
    pv.decrypt(hasil, nonce, salah)
except pv.WrongPasswordError as e:
    print(f"Kunci salah     : DITOLAK -> {e}")

rusak = bytearray(hasil)
rusak[0] ^= 1  # ubah 1 bit saja
try:
    pv.decrypt(bytes(rusak), nonce, kunci)
except pv.WrongPasswordError as e:
    print(f"Data diubah 1 bit: DITOLAK -> {e}")

print("\nSelesai. Inilah yang dilakukan pv.py setiap kali vault dibuka atau disimpan.")
