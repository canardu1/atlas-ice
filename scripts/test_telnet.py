"""Checks the Telnet decoy's rules (config/beelzebub/telnet.yaml).
The router itself is tested in Go (patches/beelzebub/0020, TELNET/router_test.go).
Run: python3 -m unittest discover -s scripts -p 'test_*.py'"""

import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


class Telnet(unittest.TestCase):
    def test_the_router_answers_everything(self):
        y = read("config", "beelzebub", "telnet.yaml")
        self.assertEqual(re.findall(r'^\s*- regex: "(.*)"$', y, re.M), ["^(.+)$"])
        self.assertEqual(re.findall(r'^\s*plugin: "(.*)"$', y, re.M), ["AtlasRouter"])
        self.assertNotIn("handler:", y)

    def test_installed_copies_with_fixed_replies_are_replaced(self):
        # install.sh recognises our own file by its first line, and keeps a backup of the old one
        sh = read("install.sh")
        m = re.search(r"grep -q '([^']+)' \"\$TY\" && ! grep -q AtlasRouter", sh)
        self.assertIsNotNone(m)
        # the new file keeps that first line, so only the name of the plugin tells them apart
        self.assertIn(m.group(1), read("config", "beelzebub", "telnet.yaml"))
        self.assertIn('cp -a "$TY" "$TY.pre-router"', sh)


if __name__ == "__main__":
    unittest.main()
