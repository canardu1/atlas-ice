#!/usr/bin/env python3
"""Build the fake shell's ~/.bitcoin/wallet.dat: a real Bitcoin Core descriptor
wallet (SQLite, the format Core writes since v23) holding nothing but an
encrypted master key, locked with a passphrase nobody knows.

bitcoin2john, btcrecover and hashcat (mode 11300) only need that master key
record, so a thief who steals the file gets a genuine hash and can burn GPU
on it for ever: the passphrase is 64 random characters written nowhere. The
wallet has no keys and no funds, and is never used on the chain.

Everything is derived from a per-install secret, so the file is the same on
every upgrade and different on every install (one hash shared by several
servers would give the honeypot away).

usage (from fakefs_seed.py): build(secret) -> (bytes, passphrase)
"""
import base64
import hashlib
import os
import sqlite3
import subprocess
import tempfile

CLIENT_VERSION = 270000
FEATURE_LATEST = 169900
WALLET_FLAG_DESCRIPTORS = 1 << 34
APPLICATION_ID = -104942375  # mainnet message start f9beb4d9, as Core's signed PRAGMA value


def stream(key, label, n):
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(key + b"|" + label + i.to_bytes(4, "big")).digest()
        i += 1
    return out[:n]


def ser_bytes(b):
    if len(b) >= 253:
        raise ValueError("record too long")
    return bytes([len(b)]) + b


def bytes_to_key(passphrase, salt, rounds):
    """Bitcoin Core's BytesToKeySHA512AES: (AES-256 key, IV)."""
    h = hashlib.sha512(passphrase + salt).digest()
    for _ in range(rounds - 1):
        h = hashlib.sha512(h).digest()
    return h[:32], h[32:48]


def aes_cbc(key, iv, data):
    r = subprocess.run(["openssl", "enc", "-aes-256-cbc", "-K", key.hex(), "-iv", iv.hex()],
                       input=data, capture_output=True, check=True)
    return r.stdout


def build(secret):
    master = stream(secret, b"master", 32)
    salt = stream(secret, b"salt", 8)
    rounds = 150000 + int.from_bytes(stream(secret, b"rounds", 4), "big") % 110000
    passphrase = base64.b64encode(stream(secret, b"passphrase", 48)).decode()
    key, iv = bytes_to_key(passphrase.encode(), salt, rounds)
    enc = aes_cbc(key, iv, master)  # 32 bytes + a full padding block = 48
    if len(enc) != 48:
        raise RuntimeError("unexpected AES output")
    mkey = ser_bytes(enc) + ser_bytes(salt) + (0).to_bytes(4, "little") + rounds.to_bytes(4, "little") + ser_bytes(b"")
    rows = [
        (ser_bytes(b"version"), CLIENT_VERSION.to_bytes(4, "little")),
        (ser_bytes(b"minversion"), FEATURE_LATEST.to_bytes(4, "little")),
        (ser_bytes(b"flags"), WALLET_FLAG_DESCRIPTORS.to_bytes(8, "little")),
        (ser_bytes(b"mkey") + (1).to_bytes(4, "little"), mkey),
        (ser_bytes(b"bestblock_nomerkle"), CLIENT_VERSION.to_bytes(4, "little") + b"\x00"),
        (ser_bytes(b"orderposnext"), (0).to_bytes(8, "little")),
    ]
    d = tempfile.mkdtemp()
    p = os.path.join(d, "wallet.dat")
    try:
        cx = sqlite3.connect(p)
        cx.execute(f"PRAGMA application_id = {APPLICATION_ID}")
        cx.execute("PRAGMA user_version = 1")
        cx.execute("CREATE TABLE main(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL)")
        cx.executemany("INSERT INTO main VALUES (?, ?)", rows)
        cx.commit()
        cx.close()
        with open(p, "rb") as f:
            return f.read(), passphrase
    finally:
        for name in os.listdir(d):
            os.remove(os.path.join(d, name))
        os.rmdir(d)


def john_hash(path):
    """The line bitcoin2john prints for this wallet (for tests and docs)."""
    cx = sqlite3.connect(path)
    for k, v in cx.execute("SELECT key,value FROM main"):
        if k[1:1 + k[0]] != b"mkey":
            continue
        enc = v[1:1 + v[0]]
        j = 1 + v[0]
        salt = v[j + 1:j + 1 + v[j]]
        j += 1 + v[j]
        rounds = int.from_bytes(v[j + 4:j + 8], "little")
        cry = enc[-32:].hex()
        return f"$bitcoin${len(cry)}${cry}${len(salt.hex())}${salt.hex()}${rounds}$2$00$2$00"
    return None
