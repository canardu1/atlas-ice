#!/usr/bin/env python3
"""Tests for breaker.sh, with a fake cscli that writes down how it was called."""
import json
import os
import subprocess
import tempfile
import unittest

HELPER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "breaker.sh")


class Breaker(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.req = os.path.join(self.tmp.name, "breaker-request.json")
        self.out = os.path.join(self.tmp.name, "run")
        self.calls = os.path.join(self.tmp.name, "calls")
        self.cscli("exit 0")

    def cscli(self, body):
        p = os.path.join(self.tmp.name, "bin")
        os.makedirs(p, exist_ok=True)
        with open(os.path.join(p, "cscli"), "w") as f:
            f.write('#!/bin/bash\necho "$*" >> "%s"\n%s\n' % (self.calls, body))
        os.chmod(os.path.join(p, "cscli"), 0o755)

    def run_helper(self, req):
        with open(self.req, "w") as f:
            f.write(req if isinstance(req, str) else json.dumps(req))
        env = dict(os.environ, PATH=os.path.join(self.tmp.name, "bin") + ":" + os.environ["PATH"], BREAKER_REQ=self.req, BREAKER_RUN=self.out)
        subprocess.run(["bash", HELPER], env=env, check=False, capture_output=True, timeout=20)
        self.assertFalse(os.path.exists(self.req), "the request must go away")
        try:
            with open(os.path.join(self.out, "ack")) as f:
                return f.read().strip()
        except FileNotFoundError:
            return ""

    def called(self):
        try:
            with open(self.calls) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def test_guard(self):
        for ip in ("198.51.100.7", "2001:db8::7"):
            self.assertEqual(self.run_helper({"op": "guard", "ip": ip, "id": "ABC234"}), "ABC234 ok")
            self.assertIn("allowlists add atlas-ice-breaker %s -e 70m" % ip, self.called())

    def test_guard_again_starts_the_time_over(self):
        self.run_helper({"op": "guard", "ip": "198.51.100.7", "id": "A"})
        calls = self.called()
        self.assertLess(calls.index("remove atlas-ice-breaker"), calls.index("add atlas-ice-breaker"))

    def test_release(self):
        self.assertEqual(self.run_helper({"op": "release", "ip": "198.51.100.7", "id": "A"}), "A ok")
        self.assertIn("allowlists remove atlas-ice-breaker 198.51.100.7", self.called())
        self.assertNotIn("add", self.called())

    def test_failure_is_told(self):
        self.cscli('[ "$2" = add ] && exit 1; exit 0')
        self.assertEqual(self.run_helper({"op": "guard", "ip": "198.51.100.7", "id": "A"}), "A failed")

    def test_refuses_anything_else(self):
        for req in ({"op": "guard", "ip": "198.51.100.7/8", "id": "A"}, {"op": "guard", "ip": "0.0.0.0/0", "id": "A"},
                    {"op": "guard", "ip": "--all", "id": "A"}, {"op": "guard", "ip": "198.51.100.7 1.2.3.4", "id": "A"},
                    {"op": "guard", "ip": "beef", "id": "A"}, {"op": "guard", "ip": "198.51.100.7", "id": "../x"},
                    {"op": "wipe", "ip": "198.51.100.7", "id": "A"}, "", "not json"):
            self.run_helper(req)
            self.assertEqual(self.called(), "", req)


if __name__ == "__main__":
    unittest.main()
