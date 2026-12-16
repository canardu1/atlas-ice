import base64, hashlib, json, os, re, shutil, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))


class FakeFSSeedTest(unittest.TestCase):
    def run_seed(self, env):
        out = os.path.join(tempfile.mkdtemp(), "seed.json")
        e = dict(os.environ, **env)
        subprocess.run([sys.executable, "-I", os.path.join(HERE, "fakefs_seed.py"), out], env=e, check=True)
        self.assertEqual(oct(os.stat(out).st_mode & 0o777), "0o640")
        return json.load(open(out))

    def test_ai_keys_land_where_thieves_look(self):
        s = self.run_seed({"BAIT_AI_KEY": "sk-proj-AAAA1111", "BAIT_ANTHROPIC_KEY": "sk-ant-api03-BBBB", "BAIT_DEEPSEEK_KEY": "sk-cccc"})
        files = s["files"]
        for p in ("/srv/app/.env", "/root/.config/ai_keys.txt", "/root/.config/litellm/config.yaml"):
            self.assertIn(p, files)
            self.assertEqual(files[p]["size"], len(files[p]["data"].encode()))
        self.assertIn("OPENAI_API_KEY=sk-proj-AAAA1111", files["/srv/app/.env"]["data"])
        self.assertIn("sk-ant-api03-BBBB", files["/root/.config/ai_keys.txt"]["data"])
        for d in ("/srv/app", "/root/.config", "/root/.config/litellm"):
            self.assertIn(d, s["dirs"])
        blob = json.dumps(s).lower()
        for word in ("atlas", "honeypot", "bait"):
            self.assertNotIn(word, blob)

    def test_missing_keys_leave_no_empty_values(self):
        s = self.run_seed({"BAIT_AI_KEY": "sk-proj-AAAA1111", "BAIT_ANTHROPIC_KEY": "", "BAIT_DEEPSEEK_KEY": ""})
        self.assertNotIn("ANTHROPIC_API_KEY=\n", s["files"]["/srv/app/.env"]["data"])


class WalletFilesTest(FakeFSSeedTest):
    SEED = " ".join(["abandon"] * 23 + ["art"])

    def test_wallet_files_are_where_thieves_look(self):
        s = self.run_seed({"BAIT_AI_KEY": "sk-proj-AAAA1111", "BTC_SEED_WORDS": self.SEED, "BTC_WALLET_PASS": "Bk0ff1ce-x1y2z3w4,Summer2023!"})
        f = s["files"]
        for d in ("/root/.electrum", "/root/.electrum/wallets", "/root/Documents"):
            self.assertIn(d, s["dirs"])
        w = f["/root/.electrum/wallets/default_wallet"]["data"]
        self.assertTrue(w.startswith("QklFMQ"), "Electrum encrypts the whole file: base64 of BIE1")
        self.assertGreater(len(w), 1500)
        self.assertIn(self.SEED, f["/root/Documents/backup_seed.txt"]["data"])
        pw = f["/root/wallet_password.txt"]["data"]
        self.assertIn("Bk0ff1ce-x1y2z3w4", pw)
        self.assertIn("Summer2023!", pw)

    def test_same_wallet_file_on_every_upgrade(self):
        env = {"BAIT_AI_KEY": "k", "BTC_SEED_WORDS": self.SEED, "BTC_WALLET_PASS": "p1"}
        a = self.run_seed(env)["files"]["/root/.electrum/wallets/default_wallet"]["data"]
        b = self.run_seed(env)["files"]["/root/.electrum/wallets/default_wallet"]["data"]
        self.assertEqual(a, b)

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl")
    def test_wallet_dat_is_a_real_encrypted_core_wallet(self):
        env = {"BAIT_AI_KEY": "k", "BTC_SEED_WORDS": self.SEED, "BTC_WALLET_PASS": "Bk0ff1ce-x1y2z3w4,Summer2023!"}
        w = self.run_seed(env)["files"]["/root/.bitcoin/wallet.dat"]
        raw = base64.b64decode(w["b64"])
        self.assertTrue(raw.startswith(b"SQLite format 3\x00"))
        self.assertTrue(w["bin"])
        self.assertEqual(w["size"], len(raw))
        self.assertNotIn("data", w)
        self.assertNotIn(b"Bk0ff1ce", raw)
        self.assertEqual(self.run_seed(env)["files"]["/root/.bitcoin/wallet.dat"]["b64"], w["b64"], "same file on every upgrade")

    def test_no_seed_no_seed_file(self):
        f = self.run_seed({"BAIT_AI_KEY": "k", "BTC_SEED_WORDS": "", "BTC_WALLET_PASS": "p1"})["files"]
        self.assertNotIn("/root/Documents/backup_seed.txt", f)


if __name__ == "__main__":
    unittest.main()


class AWSKeysTest(FakeFSSeedTest):
    def test_canary_keys_from_the_settings_land_in_aws_credentials(self):
        s = self.run_seed({"BAIT_AI_KEY": "sk-proj-AAAA1111", "BAIT_AWS_KEY_ID": FAKE_ID,
                           "BAIT_AWS_SECRET": "a" * 36 + "/+Bc"})
        creds = s["files"]["/root/.aws/credentials"]["data"]
        self.assertIn("[default]\naws_access_key_id = " + FAKE_ID + "\naws_secret_access_key = " + "a" * 36 + "/+Bc\n", creds)
        self.assertIn("region = eu-central-1", s["files"]["/root/.aws/config"]["data"])
        self.assertIn("AWS_ACCESS_KEY_ID=" + FAKE_ID, s["files"]["/srv/app/.env"]["data"])
        self.assertIn("/root/.aws", s["dirs"])

    def test_without_canary_keys_the_shell_shows_the_web_baits_keys(self):
        # the same derivation as lures/baitkeys.go, pinned by a shared vector
        s = self.run_seed({"BAIT_AWS_KEY_ID": "", "BAIT_AWS_SECRET": "", "ATLAS_BAIT_HOST": "backup-office"})
        creds = s["files"]["/root/.aws/credentials"]["data"]
        kid = re.search(r"aws_access_key_id = (\S+)", creds).group(1)
        sec = re.search(r"aws_secret_access_key = (\S+)", creds).group(1)
        self.assertEqual(hashlib.sha256(f"{kid}|{sec}".encode()).hexdigest(), AWS_VECTOR_DIGEST)


# SHA-256 of "id|secret" for host backup-office; lures/baitkeys_vector_test.go pins the same
AWS_VECTOR_DIGEST = "76abe690121d29856cf4e990c6ebc4d17ab01df99d3872d139db891513713bfa"
FAKE_ID = "AKIA" + "Z" * 16  # built, so no key-shaped literal sits in the repo
