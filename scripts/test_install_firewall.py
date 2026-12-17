#!/usr/bin/env python3
"""Tests for the Plesk firewall block of install.sh.

The mail and FTP decoys listen on high ports and an iptables REDIRECT sends
:25/:110/:143/:21 to them. The filter table sees the packet after the NAT
rewrite, so the Plesk firewall (default policy DROP) must allow the high port
too, or every redirected connection is dropped.

The test cuts the firewall block out of install.sh and runs it with a fake
plesk-firewall.sh that prints the ports it was asked to open.
"""
import os
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
INSTALL = os.path.join(HERE, "..", "install.sh")
START = "# ---------------------------------------------------------------- Plesk firewall"


def firewall_block():
    with open(INSTALL) as f:
        text = f.read()
    i = text.index(START)
    j = text.index("\nfi\n", i)
    return text[i:j + 4]


def opened_ports(lures):
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "scripts"))
        with open(os.path.join(d, "scripts", "plesk-firewall.sh"), "w") as f:
            f.write('echo "$2"\n')
        script = "\n".join([
            "PLESK=1", f"REL={d}", f"LURES={lures}",
            'lure_on() { [[ ",$LURES," == *",$1,"* ]]; }',
            "warn() { echo \"$*\" >&2; }",
            "TARPIT_PORT=22 SHELL_PORT=2222 LURE_HTTP_PORT=8088",
            "LURE_SMTP_PORT=2525 LURE_POP3_PORT=8110 LURE_IMAP_PORT=8143 LURE_FTP_PORT=8021",
            firewall_block(),
        ])
        out = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True)
        return set(out.stdout.strip().split(","))


class FirewallPorts(unittest.TestCase):
    def test_redirected_decoys_open_real_and_high_port(self):
        ports = opened_ports("smtp,pop3,imap,ftp")
        for p in ("25", "2525", "110", "8110", "143", "8143", "21", "8021"):
            self.assertIn(p + "/tcp", ports)

    def test_no_mail_ports_without_mail_decoys(self):
        ports = opened_ports("es")
        for p in ("25", "2525", "110", "8110", "143", "8143", "21", "8021"):
            self.assertNotIn(p + "/tcp", ports)


if __name__ == "__main__":
    unittest.main()
