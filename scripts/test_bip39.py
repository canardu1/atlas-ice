import hashlib, os, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import bip39  # noqa: E402

REAL = os.path.join(HERE, "bip39-english.txt")


def checksum_ok(words, wl):
    idx = [wl.index(w) for w in words]
    bits = "".join(f"{i:011b}" for i in idx)
    ent_len = len(bits) * 32 // 33
    ent = int(bits[:ent_len], 2).to_bytes(ent_len // 8, "big")
    want = f"{hashlib.sha256(ent).digest()[0]:08b}"[: len(bits) - ent_len]
    return bits[ent_len:] == want


class Bip39Test(unittest.TestCase):
    def wordlist(self):
        p = os.path.join(tempfile.mkdtemp(), "wl.txt")
        with open(p, "w") as f:
            f.write("".join(f"w{i:04d}\n" for i in range(2048)))
        return p

    def test_24_words_with_a_valid_checksum(self):
        p = self.wordlist()
        wl = bip39.load(p)
        for _ in range(20):
            words = bip39.generate(wl).split()
            self.assertEqual(len(words), 24)
            self.assertTrue(checksum_ok(words, wl))

    def test_fresh_each_time(self):
        wl = bip39.load(self.wordlist())
        self.assertNotEqual(bip39.generate(wl), bip39.generate(wl))

    def test_rejects_a_wrong_list(self):
        p = os.path.join(tempfile.mkdtemp(), "bad.txt")
        open(p, "w").write("abandon\nability\n")
        with self.assertRaises(ValueError):
            bip39.load(p)

    def test_vendored_list_is_the_official_one(self):
        with open(REAL, "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda")

    def test_installer_seed_is_a_valid_mnemonic(self):
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "bip39.py"), REAL], capture_output=True, text=True, check=True)
        words = r.stdout.split()
        wl = bip39.load(REAL)
        self.assertEqual(len(words), 24)
        self.assertTrue(checksum_ok(words, wl))

    def test_known_vector(self):
        # BIP39 test vector: all-zero 256-bit entropy
        wl = bip39.load(REAL)
        self.assertEqual(bip39.from_entropy(bytes(32), wl), " ".join(["abandon"] * 23 + ["art"]))

    def test_cli_prints_nothing_without_the_list(self):
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "bip39.py"), "/nonexistent/list"], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")


if __name__ == "__main__":
    unittest.main()
