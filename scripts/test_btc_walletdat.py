import hashlib, os, shutil, sqlite3, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import btc_walletdat as W  # noqa: E402

KEY = b"seed words|pass-one|pass-two"


def compact(b, i):
    n = b[i]
    if n < 253:
        return n, i + 1
    if n == 253:
        return int.from_bytes(b[i + 1:i + 3], "little"), i + 3
    return int.from_bytes(b[i + 1:i + 5], "little"), i + 5


def mkey_of(path):
    """Read the master key record the way bitcoin2john does."""
    cx = sqlite3.connect(path)
    for k, v in cx.execute("SELECT key,value FROM main"):
        n, i = compact(k, 0)
        if k[i:i + n] != b"mkey":
            continue
        ln, j = compact(v, 0)
        enc = v[j:j + ln]
        j += ln
        ln, j = compact(v, j)
        salt = v[j:j + ln]
        j += ln
        method = int.from_bytes(v[j:j + 4], "little")
        rounds = int.from_bytes(v[j + 4:j + 8], "little")
        return enc, salt, method, rounds
    return None


def decrypts(enc, salt, rounds, passphrase):
    """Bitcoin Core's BytesToKeySHA512AES, then AES-256-CBC: a right
    passphrase leaves a 32-byte key and a full block of 0x10 padding."""
    h = hashlib.sha512(passphrase + salt).digest()
    for _ in range(rounds - 1):
        h = hashlib.sha512(h).digest()
    r = subprocess.run(["openssl", "enc", "-d", "-aes-256-cbc", "-nopad", "-K", h[:32].hex(), "-iv", h[32:48].hex()],
                       input=enc, capture_output=True, check=True)
    return r.stdout[32:] == bytes([16]) * 16


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class WalletDatTest(unittest.TestCase):
    def build(self, key=KEY):
        p = os.path.join(tempfile.mkdtemp(), "wallet.dat")
        data, passphrase = W.build(key)
        open(p, "wb").write(data)
        return p, data, passphrase

    def test_key_derivation_cracks_john_the_rippers_vector(self):
        # bitcoin_fmt_plug.c, bitcoin_tests[]: the "openwall" wallet
        enc = bytes.fromhex("169ce74743c260678fbbba92e926198702fd84e46ba555190f6f3d82f6852e4adeaa340d2ac065288e8605f13d1d7c86")
        salt = bytes.fromhex("26049c64dda292d5")
        self.assertTrue(decrypts(enc, salt, 177864, b"openwall"))
        self.assertFalse(decrypts(enc, salt, 177864, b"openwal1"))
        k, iv = W.bytes_to_key(b"openwall", salt, 177864)  # the generator's own derivation agrees
        h = hashlib.sha512(b"openwall" + salt).digest()
        for _ in range(177864 - 1):
            h = hashlib.sha512(h).digest()
        self.assertEqual((k, iv), (h[:32], h[32:48]))

    def test_a_real_sqlite_descriptor_wallet(self):
        p, data, _ = self.build()
        self.assertTrue(data.startswith(b"SQLite format 3\x00"))
        cx = sqlite3.connect(p)
        self.assertEqual(cx.execute("PRAGMA quick_check").fetchone()[0], "ok")
        self.assertEqual(cx.execute("PRAGMA application_id").fetchone()[0], -104942375)  # mainnet magic f9beb4d9
        self.assertEqual(cx.execute("PRAGMA user_version").fetchone()[0], 1)
        cols = [r[1] for r in cx.execute("PRAGMA table_info(main)")]
        self.assertEqual(cols, ["key", "value"])

    def test_the_master_key_is_what_crackers_read(self):
        p, _, passphrase = self.build()
        enc, salt, method, rounds = mkey_of(p)
        self.assertEqual((len(enc), len(salt), method), (48, 8, 0))  # bitcoin2john: 96 hex, 16 hex salt, method 0
        self.assertTrue(150000 <= rounds < 260000)
        self.assertTrue(decrypts(enc, salt, rounds, passphrase.encode()), "a genuine hash, not noise")
        self.assertFalse(decrypts(enc, salt, rounds, b"pass-one"))

    def test_the_passphrase_is_long_and_not_on_the_box(self):
        _, data, passphrase = self.build()
        self.assertGreaterEqual(len(passphrase), 64)
        self.assertNotIn(passphrase.encode(), data)
        self.assertNotIn(b"pass-one", data)

    def test_same_install_same_file_other_install_other_hash(self):
        _, a, _ = self.build()
        _, b, _ = self.build()
        _, c, _ = self.build(b"another install")
        self.assertEqual(a, b)
        self.assertNotEqual(mkey_of(self.build()[0])[:2], mkey_of(self.build(b"another install")[0])[:2])

    def test_hash_line_like_bitcoin2john(self):
        p, _, _ = self.build()
        enc, salt, _, rounds = mkey_of(p)
        line = W.john_hash(p)
        self.assertEqual(line, f"$bitcoin$64${enc[-32:].hex()}$16${salt.hex()}${rounds}$2$00$2$00")


if __name__ == "__main__":
    unittest.main()
