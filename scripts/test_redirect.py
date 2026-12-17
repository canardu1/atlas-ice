#!/usr/bin/env python3
"""Tests for atlas-ice-redirect.sh: rules applied once, removable, no dupes.

Runs the script against a fake `iptables` binary that mimics -C/-A/-D/-L
against a state file, so it works on machines without iptables (or root).
"""
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "atlas-ice-redirect.sh")

FAKE_IPTABLES = r"""#!/usr/bin/env bash
# Fake iptables for tests: -C checks the state file, -A appends, -D removes.
STATE="${IPTABLES_STATE:?}"
args="$*"
# invoked as: iptables -t nat <op> PREROUTING <spec>
if [ "$3" = "-C" ]; then
  spec="${args#*PREROUTING }"
  grep -Fxq -- "$spec" "$STATE" && exit 0 || exit 1
elif [ "$3" = "-A" ]; then
  spec="${args#*PREROUTING }"
  echo "$spec" >> "$STATE"
  exit 0
elif [ "$3" = "-D" ]; then
  spec="${args#*PREROUTING }"
  grep -Fxv -- "$spec" "$STATE" > "$STATE.tmp" 2>/dev/null || true
  mv "$STATE.tmp" "$STATE"
  exit 0
elif [ "$3" = "-L" ]; then
  n=0
  while IFS= read -r l; do n=$((n+1)); echo "$n $l"; done < "$STATE"
  exit 0
fi
exit 0
"""


def run(script_args, env_extra, state):
    env = dict(os.environ)
    env.update(env_extra)
    env["IPTABLES_STATE"] = state
    return subprocess.run(["bash", SCRIPT, script_args], env=env,
                          capture_output=True, text=True)


class TestRedirect(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.state = os.path.join(self.tmp, "state")
        open(self.state, "w").close()
        self.ipt = os.path.join(self.tmp, "iptables")
        with open(self.ipt, "w") as f:
            f.write(FAKE_IPTABLES)
        os.chmod(self.ipt, 0o755)
        self.env = {"IPTABLES": self.ipt}

    def rules(self):
        with open(self.state) as f:
            return [l.strip() for l in f if l.strip()]

    def test_apply_idempotent(self):
        for _ in range(3):
            r = run("apply", self.env, self.state)
            self.assertEqual(r.returncode, 0, r.stderr)
        rules = self.rules()
        self.assertEqual(len(rules), 4, rules)
        self.assertEqual(len(set(rules)), 4, "duplicate rules applied")
        self.assertTrue(any("--dport 25 " in r and "--to-ports 2525" in r for r in rules))
        self.assertTrue(any("--dport 110 " in r and "--to-ports 8110" in r for r in rules))
        self.assertTrue(any("--dport 143 " in r and "--to-ports 8143" in r for r in rules))
        self.assertTrue(any("--dport 21 " in r and "--to-ports 8021" in r for r in rules))
        for r in rules:
            self.assertIn("atlas-ice-redirect", r)
            self.assertIn("-p tcp", r)

    def test_remove_all(self):
        run("apply", self.env, self.state)
        run("apply", self.env, self.state)  # twice: remove must drain dups too
        r = run("remove", self.env, self.state)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.rules(), [])
        r = run("status", self.env, self.state)
        self.assertIn("no redirect rules", r.stdout)

    def test_partial_ports(self):
        # like a Plesk box with real Postfix on :25: only the free ports redirect
        env = dict(self.env, REDIRECT_ENABLE="110 143 21")
        r = run("apply", env, self.state)
        self.assertEqual(r.returncode, 0, r.stderr)
        rules = self.rules()
        self.assertEqual(len(rules), 3)
        self.assertFalse(any("--dport 25 " in r for r in rules))
        run("remove", env, self.state)
        self.assertEqual(self.rules(), [])

    def test_comma_list(self):
        # the env file writes a comma list: an unquoted "25 110" breaks `. atlas-ice.env`
        env = dict(self.env, REDIRECT_ENABLE="110,21")
        r = run("apply", env, self.state)
        self.assertEqual(r.returncode, 0, r.stderr)
        rules = self.rules()
        self.assertEqual(len(rules), 2, rules)
        self.assertTrue(any("--dport 110 " in x for x in rules))
        self.assertTrue(any("--dport 21 " in x for x in rules))

    def test_empty_enable_means_none(self):
        # the env file writes REDIRECT_ENABLE= when no mail/FTP decoy is kept:
        # empty must mean "no rules", not "all four"
        env = dict(self.env, REDIRECT_ENABLE="")
        r = run("apply", env, self.state)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.rules(), [])

    def test_custom_lure_ports(self):
        env = dict(self.env, LURE_SMTP_PORT="2526", LURE_FTP_PORT="8022")
        run("apply", env, self.state)
        rules = self.rules()
        self.assertTrue(any("--dport 25 " in r and "--to-ports 2526" in r for r in rules))
        self.assertTrue(any("--dport 21 " in r and "--to-ports 8022" in r for r in rules))


if __name__ == "__main__":
    unittest.main(verbosity=1)
