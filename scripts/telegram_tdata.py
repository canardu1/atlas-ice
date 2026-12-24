"""An invented Telegram Desktop profile (the tdata folder) for the fake shell.

The files have the names, sizes and checksums Telegram Desktop 5.12 writes, so
a thief's tool accepts them and concludes that a local passcode protects the
account. There is no account: everything that should be encrypted is noise
drawn from this install's own secrets, so no passcode ever opens it.

File layout, from the app's public source (storage_file_utilities.cpp,
storage_domain.cpp, storage_account.cpp): "TDF$", version (int32 LE), a run of
byte arrays each with its length (uint32 BE), then the MD5 of the body, its
length, the version and the magic. An encrypted block is 16 bytes of message
key plus AES blocks.
"""
import hashlib
import struct

VERSION = 5012003  # 5.12.3
ACCOUNT = "D877F783D5D3EF8C"  # MD5("data"), the first account's name on every computer
MAGIC = b"TDF$"
NULL = None  # Qt writes a null byte array as length 0xffffffff
DIRS = (ACCOUNT, "user_data", "user_data/cache", "user_data/media_cache", "emoji", "dumps", "temp_data")


def noise(key, what, n):
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(key + b"|" + what.encode() + b"|" + str(i).encode()).digest()
        i += 1
    return out[:n]


def tdf(*parts):
    body = b"".join(struct.pack(">I", 0xFFFFFFFF) if p is NULL else struct.pack(">I", len(p)) + p for p in parts)
    version = struct.pack("<i", VERSION)
    return MAGIC + version + body + hashlib.md5(body + struct.pack("<i", len(body)) + version + MAGIC).digest()


def files(secret):
    """{path inside tdata: bytes}"""
    key = hashlib.sha256(b"tdata|" + secret).digest()

    def enc(what, plain):  # what a block of `plain` bytes becomes once encrypted
        return noise(key, what, 16 + (4 + plain + 15) // 16 * 16)

    pick = noise(key, "sizes", 32)
    out = {
        # salt, the local key wrapped with the passcode, the list of accounts
        "key_datas": tdf(noise(key, "salt", 32), enc("wrapped", 256), enc("accounts", 12)),
        ACCOUNT + "s": tdf(enc("mtp", 1100 + pick[0] * 4)),
        "settingss": tdf(noise(key, "settings salt", 32), enc("settings", 1500 + pick[1] * 3)),
        "usertag": noise(key, "usertag", 8),
        ACCOUNT + "/maps": tdf(NULL, NULL, enc("map", 300 + pick[2])),
        ACCOUNT + "/configs": tdf(enc("config", 900 + pick[3])),
    }
    # stickers, recent hashtags, drafts...: files named by random keys
    for i in range(5 + pick[4] % 4):
        name = noise(key, f"name {i}", 8).hex().upper() + "s"
        out[f"{ACCOUNT}/{name}"] = tdf(enc(name, 120 + pick[5 + i] * (3 if i % 2 else 90)))
    return out
