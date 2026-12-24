import base64, hashlib, json, os, struct, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import telegram_tdata as tg  # noqa: E402

TDATA = "/home/accounting/.local/share/TelegramDesktop/tdata"


def parse(raw):
    """Telegram Desktop's own checks when it opens a file: magic, version, MD5."""
    assert raw[:4] == b"TDF$", raw[:4]
    version, body, md5 = raw[4:8], raw[8:-16], raw[-16:]
    want = hashlib.md5(body + struct.pack("<i", len(body)) + version + b"TDF$").digest()
    assert md5 == want, "md5"
    parts, i = [], 0
    while i < len(body):
        n = struct.unpack(">I", body[i:i + 4])[0]
        i += 4
        if n == 0xFFFFFFFF:
            parts.append(None)
            continue
        parts.append(body[i:i + n])
        i += n
    assert i == len(body)
    return struct.unpack("<i", version)[0], parts


class TdataTest(unittest.TestCase):
    def test_key_file_has_the_layout_the_app_writes(self):
        raw = tg.files(b"k")["key_datas"]
        self.assertEqual(len(raw), 388)
        version, parts = parse(raw)
        self.assertEqual(version, 5012003)
        self.assertEqual([len(p) for p in parts], [32, 288, 32])  # salt, wrapped key, account list

    def test_every_file_passes_the_apps_checks(self):
        f = tg.files(b"k")
        self.assertEqual(tg.ACCOUNT, "D877F783D5D3EF8C")
        for n in ("key_datas", "settingss", tg.ACCOUNT + "s", tg.ACCOUNT + "/maps", tg.ACCOUNT + "/configs"):
            self.assertIn(n, f)
        for n, raw in f.items():
            if n == "usertag":
                self.assertEqual(len(raw), 8)
                continue
            _, parts = parse(raw)
            self.assertEqual(len(parts[-1]) % 16, 0, n)
        self.assertEqual(parse(f[tg.ACCOUNT + "/maps"])[1][:2], [None, None])

    def test_account_folder_name_is_md5_of_data(self):
        k = struct.unpack("<Q", hashlib.md5(b"data").digest()[:8])[0]
        self.assertEqual("".join("0123456789ABCDEF"[(k >> 4 * i) & 15] for i in range(16)), tg.ACCOUNT)

    def test_an_empty_passcode_does_not_open_it(self):
        _, (salt, wrapped, _) = parse(tg.files(b"k")["key_datas"])
        # the app derives the key, decrypts and compares SHA-1 with the first 16
        # bytes; here there is nothing behind them, only noise
        self.assertGreater(len(set(wrapped)), 150)
        self.assertGreater(len(set(salt)), 20)

    def test_same_on_upgrade_different_per_install(self):
        self.assertEqual(tg.files(b"k"), tg.files(b"k"))
        a, b = tg.files(b"k"), tg.files(b"other")
        self.assertNotEqual(a["key_datas"], b["key_datas"])
        self.assertNotEqual(sorted(a), sorted(b))
        self.assertNotEqual(a[tg.ACCOUNT + "s"], b[tg.ACCOUNT + "s"])

    def seed(self, words):
        out = os.path.join(tempfile.mkdtemp(), "seed.json")
        env = dict(os.environ, BTC_SEED_WORDS=words, BTC_WALLET_PASS="p1")
        subprocess.run([sys.executable, "-I", os.path.join(HERE, "fakefs_seed.py"), out], env=env, check=True)
        return json.load(open(out))

    def test_the_seed_carries_it(self):
        s = self.seed("abandon art")
        for d in ("/home/accounting/.local", TDATA, TDATA + "/" + tg.ACCOUNT, TDATA + "/user_data"):
            self.assertIn(d, s["dirs"])
        f = s["files"][TDATA + "/key_datas"]
        self.assertEqual(parse(base64.b64decode(f["b64"]))[0], 5012003)
        total = sum(e["size"] for p, e in s["files"].items() if p.startswith(TDATA))
        self.assertLess(total, 200_000)
        other = self.seed("zoo zone")
        self.assertNotEqual(f["b64"], other["files"][TDATA + "/key_datas"]["b64"])


if __name__ == "__main__":
    unittest.main()
