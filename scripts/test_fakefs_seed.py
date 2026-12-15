import json, os, subprocess, sys, tempfile, unittest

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


if __name__ == "__main__":
    unittest.main()
