"""Checks the Telnet decoy's canned replies (config/beelzebub/telnet.yaml).
Beelzebub uses the first rule whose regex matches, and its replies are fixed text.
Run: python3 -m unittest discover -s scripts -p 'test_*.py'"""

import os
import re
import unittest

YAML = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config", "beelzebub", "telnet.yaml")


def rules():
    out, rx = [], None
    with open(YAML) as f:
        for line in f:
            m = re.match(r'\s*- regex: "(.*)"\s*$', line)
            if m:
                rx = m.group(1).encode().decode("unicode_escape")
            h = re.match(r'\s*handler: "(.*)"\s*$', line)
            if h:
                out.append((rx, h.group(1)))
    return out


def reply(cmd):
    return next((h for rx, h in rules() if re.search(rx, cmd)), None)


class Telnet(unittest.TestCase):
    def test_no_reply_has_a_placeholder(self):
        for rx, h in rules():
            self.assertNotIn("$", h, rx)

    def test_busybox_names_the_applet_like_real_busybox(self):
        # Mirai and its branches check for "<WORD>: applet not found"
        for word in ["MIRAI", "ECCHI", "MASUTA", "SATORI", "SORA", "OWARI", "JOSHO", "LZRD"]:
            self.assertEqual(reply(f"/bin/busybox {word}"), f"{word}: applet not found", word)

    def test_echo_is_left_to_beelzebub(self):
        # patches/beelzebub/0015 echoes any word itself: no fixed echo words here,
        # only the fallback for lines it cannot follow, such as "echo $(id)"
        echo = [rx for rx, _ in rules() if rx.startswith("^echo")]
        self.assertEqual(echo, ["^echo( .*)?$"])
        self.assertEqual(reply("echo $(id)"), "")
        self.assertEqual(reply("ps aux"), "sh: not found")

if __name__ == "__main__":
    unittest.main()
