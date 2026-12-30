#!/usr/bin/env python3
"""Tests for perimeter.py: a fake server on disk and canned command output."""
import base64
import contextlib
import gzip
import hashlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import perimeter as pm  # noqa: E402

NOW = 1798000000
KEY = base64.b64encode(b"throwaway-test-key-one").decode()
KEY2 = base64.b64encode(b"throwaway-test-key-two").decode()


def fp(k):
    return "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(k)).digest()).decode().rstrip("=")


class Fake(pm.System):
    def __init__(self, root):
        super().__init__(root=root, out=os.path.join(root, "out"))
        os.makedirs(self.out)
        self.t = NOW
        self.journal, self.alerts, self.decisions = [], [], 0
        self.units = {"fail2ban", "crowdsec"}
        self.ports = [("0.0.0.0:22022", "/system.slice/ssh.service"), ("*:22", "/system.slice/atlas-ice-shell.service"), ("127.0.0.1:8090", "/system.slice/x.service")]
        self.apt = "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
        self.sshd = "port 22022\npasswordauthentication no\npermitrootlogin without-password\n"
        self.certs, self.missing, self.calls = {}, set(), []

    def now(self):
        return self.t

    def has(self, cmd):
        return cmd == "cscli" and cmd not in self.missing

    def write(self, path, text, mtime=None):
        p = self.path(path)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(text if isinstance(text, bytes) else text.encode())
        os.utime(p, (mtime or self.t, mtime or self.t))

    def run(self, *cmd, timeout=30):
        self.calls.append(cmd)
        c = cmd[0]
        if c in self.missing:
            return None
        if c == "journalctl":
            since = next(float(a[1:]) for a in cmd if a.startswith("@"))
            return "\n".join(json.dumps(e) for e in self.journal if int(e["__REALTIME_TIMESTAMP"]) / 1e6 >= since)
        if c == "cscli":
            return json.dumps(self.alerts) if cmd[1] == "alerts" else json.dumps([{"decisions": [{}]}] * self.decisions)
        if c == "systemctl":
            return "active" if cmd[2].removesuffix(".service") in self.units else "inactive"
        if c == "ss":
            return "\n".join(f"LISTEN 0 128 {a} 0.0.0.0:* cgroup:{g}" for a, g in self.ports)
        if c == "apt-get":
            return self.apt
        if c == "sshd":
            return self.sshd
        if c == "openssl":
            return self.certs.get(cmd[cmd.index("-in") + 1].removeprefix(self.root))
        return None

    def ssh(self, msg, at=None, pid=None, uid="0"):
        at = self.t + 10 if at is None else at  # before the next collect()
        self.journal.append({"__REALTIME_TIMESTAMP": str(int(at * 1e6)), "_PID": str(pid or 1000 + len(self.journal)), "_UID": uid, "MESSAGE": msg})

    def accept(self, ip="198.51.100.7", key=KEY, user="root", at=None, uid="0", method="publickey"):
        tail = f" ssh2: ED25519 {fp(key)}" if method == "publickey" else " ssh2"
        self.ssh(f"Accepted {method} for {user} from {ip} port 50000{tail}", at, uid=uid)

    def collect(self, step=60):
        self.t += step
        return pm.collect(self)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        s = self.s = Fake(self.tmp.name)
        s.write("/etc/passwd", "root:x:0:0::/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\nops:x:1000:1000::/home/ops:/bin/bash\nshop_x:x:10001:1003::/var/www/vhosts/shop.example.com:/bin/bash\n")
        s.write("/etc/group", "root:x:0:\nsudo:x:27:ops\n")
        s.write("/root/.ssh/authorized_keys", f"ssh-ed25519 {KEY} laptop\n")
        s.write("/etc/crontab", "0 1 * * * root true\n")

    def levels(self, d):
        return [(a["level"], a["text"]) for a in d["alerts"]]


class RealDoor(Base):
    def test_first_run_learns_the_logins_it_finds(self):
        self.s.accept(at=NOW - 3 * 86400)
        d = self.s.collect()
        self.assertEqual(d["ssh"]["ok7"], 1)
        l = d["ssh"]["logins"][0]
        self.assertEqual((l["user"], l["ip"], l["label"], l["mark"]), ("root", "198.51.100.7", "laptop", ""))
        self.assertEqual(d["alerts"], [])

    def test_new_key_is_red_until_acknowledged(self):
        self.s.accept()
        self.s.collect()
        self.s.accept(ip="203.0.113.9", key=KEY2)
        d = self.s.collect()
        self.assertEqual(self.levels(d), [("bad", "Login as root with a key never seen before")])
        self.assertEqual(d["ssh"]["logins"][0]["mark"], "new")
        d = self.s.collect(3 * 86400)
        self.assertEqual(len(d["alerts"]), 1)
        pm.acknowledge(self.s)
        d = self.s.collect()
        self.assertEqual(d["alerts"], [])
        self.assertEqual(d["ssh"]["logins"][0]["mark"], "")

    def test_password_login_is_red(self):
        self.s.collect()
        self.s.accept(method="password")
        self.assertEqual(self.levels(self.s.collect()), [("bad", "Login as root with a password")])

    def test_known_key_from_a_new_network_is_amber_for_a_day(self):
        self.s.accept()
        self.s.collect()
        self.s.accept(ip="198.51.7.1")  # same /16
        self.assertEqual(self.s.collect()["alerts"], [])
        self.s.accept(ip="203.0.113.9")
        self.assertEqual(self.levels(self.s.collect()), [("warn", "Login as root from a new network")])
        self.assertEqual(self.s.collect(86400)["alerts"], [])

    def test_allowlisted_address_is_not_a_new_network(self):
        self.s.write("/etc/atlas-ice/atlas-ice.env", "ALLOWLIST=203.0.113.0/24,home.example.com\n")
        self.s.accept()
        self.s.collect()
        self.s.accept(ip="203.0.113.9")
        self.assertEqual(self.s.collect()["alerts"], [])

    def test_lines_not_written_by_root_are_ignored(self):
        self.s.collect()
        self.s.accept(key=KEY2, uid="1000")  # logger -t sshd, from any local user
        d = self.s.collect()
        self.assertEqual((d["alerts"], d["ssh"]["ok7"]), ([], 0))

    def test_an_attempt_counts_once(self):
        self.s.ssh("Invalid user oracle from 203.0.113.5 port 4000", pid=7)
        self.s.ssh("Failed password for invalid user oracle from 203.0.113.5 port 4000 ssh2", pid=7)
        self.s.ssh("Failed password for root from 203.0.113.6 port 4000 ssh2", pid=8)
        self.s.ssh("Failed password for root from 203.0.113.6 port 4000 ssh2", pid=8)
        self.s.ssh("Connection closed by authenticating user root 203.0.113.7 port 4000 [preauth]", pid=9)
        d = self.s.collect()
        self.assertEqual((d["ssh"]["fail7"], d["ssh"]["fail24"]), (4, 4))
        self.assertEqual(set(d["touched"]), {"203.0.113.5", "203.0.113.6", "203.0.113.7"})
        self.assertEqual(d["touched"]["203.0.113.6"], {"ssh": [2, NOW + 10, NOW + 10]})
        self.assertEqual(self.s.collect()["ssh"]["fail7"], 4)  # never counted twice
        self.assertEqual(self.s.collect(8 * 86400)["ssh"]["fail7"], 0)

    def test_who_was_turned_away(self):
        self.s.accept(ip="198.51.100.4")
        self.s.ssh("Connection closed by authenticating user root 198.51.100.4 port 4000 [preauth]", pid=6)
        self.s.ssh("Failed password for root from 203.0.113.6 port 4000 ssh2", pid=8)
        self.s.ssh("Failed password for root from 203.0.113.6 port 4000 ssh2", pid=8)
        d = self.s.collect()
        self.assertEqual(d["refused"], {"198.51.100.4": [1, NOW + 10, NOW + 10, 1], "203.0.113.6": [2, NOW + 10, NOW + 10, 0]})
        self.assertEqual(sum(v[0] for v in d["refused"].values()), d["ssh"]["fail7"])
        self.assertNotIn("198.51.100.4", d["touched"])  # the owner is not an attacker
        self.assertEqual(self.s.collect()["refused"]["203.0.113.6"][0], 2)
        self.assertEqual(self.s.collect(8 * 86400)["refused"], {})

    def test_an_older_memory_is_not_damaged(self):
        self.s.ssh("Failed password for root from 203.0.113.6 port 4000 ssh2", pid=8)
        self.s.collect()
        p = os.path.join(self.s.out, "state.json")
        with open(p) as f:
            st = json.load(f)
        del st["refused"]
        with open(p, "w") as f:
            json.dump(st, f)
        self.s.ssh("Failed password for root from 203.0.113.6 port 4001 ssh2", at=self.s.t + 30, pid=9)
        d = self.s.collect()
        self.assertEqual((d["alerts"], d["refused"]["203.0.113.6"][0], d["touched"]["203.0.113.6"]["ssh"][0]), ([], 2, 2))

    def test_hostile_user_name(self):
        self.s.ssh('Invalid user <img src=x> from 1.1.1.1 port 1 from 203.0.113.5 port 4000')
        d = self.s.collect()
        self.assertEqual(list(d["touched"]), ["203.0.113.5"])
        self.assertNotIn("<", json.dumps(d))

    def test_no_journal_says_so(self):
        self.s.missing.add("journalctl")
        self.assertFalse(self.s.collect()["ssh"]["ok"])

    def test_an_outage_of_the_journal_loses_nothing(self):
        self.s.collect()
        self.s.ssh("Failed password for root from 203.0.113.6 port 4000 ssh2", at=self.s.t + 30)
        self.s.missing.add("journalctl")
        self.s.collect()
        self.s.missing.clear()
        self.assertEqual(self.s.collect()["ssh"]["fail7"], 1)

    def test_hosted_users_are_not_named(self):
        self.s.write("/var/www/vhosts/shop.example.com/.ssh/authorized_keys", f"ssh-ed25519 {KEY2} dev@shop.example.com\n")
        self.s.accept(user="shop_x", key=KEY2)
        self.s.collect()
        self.s.write("/var/spool/cron/crontabs/shop_x", "* * * * * true\n")
        self.s.collect()
        text = json.dumps(self.s.collect())
        self.assertNotIn("shop", text)
        self.assertIn("hosted user", text)


class Shield(Base):
    def f2b(self, *rows):
        p = self.s.path("/var/lib/fail2ban/fail2ban.sqlite3")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        c = sqlite3.connect(p)
        c.execute("create table if not exists bans(jail text, ip text, timeofban integer, bantime integer, bancount integer, data json)")
        c.execute("create table if not exists bips(ip text, jail text, timeofban integer, bantime integer, bancount integer, data json)")
        for r in rows:
            c.execute("insert into bans(jail,ip,timeofban,bantime) values(?,?,?,?)", r)
            c.execute("insert into bips(jail,ip,timeofban,bantime) values(?,?,?,?)", r)
        c.commit()
        c.close()

    def row(self, d, i):
        return next(r for r in d["shield"]["rows"] if r["id"] == i)

    def tool(self, d, i):
        return next(t for t in d["shield"]["tools"] if t["id"] == i)

    def test_fail2ban(self):
        self.f2b(("plesk-modsecurity", "203.0.113.1", NOW - 100, 600), ("ssh", "203.0.113.2", NOW - 7200, 600), ("recidive", "203.0.113.3", NOW - 50, -1))
        d = self.s.collect()
        self.assertEqual([self.row(d, i)["total"] for i in ("ssh", "web", "repeat")], [1, 1, 1])
        self.assertEqual(self.tool(d, "fail2ban")["banned"], 2)  # the ssh ban is over
        self.assertEqual(self.s.collect()["shield"]["rows"], d["shield"]["rows"])

    def test_crowdsec_leaves_out_the_traps(self):
        def a(sc, ip, scope="Ip"):
            return {"scenario": sc, "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW - 30)), "source": {"scope": scope, "value": ip}}
        self.s.alerts = [a("atlas-ice/honeypot-ban", "203.0.113.1"), a("crowdsecurity/endlessh-bf", "203.0.113.2"),
                         a("crowdsecurity/postfix-spam", "203.0.113.3"), a("crowdsecurity/ssh-bf", "203.0.113.4"),
                         a("crowdsecurity/netgear_rce", "203.0.113.5"), a("update : +10/-3 IPs", "", "crowdsecurity/community-blocklist")]
        self.s.decisions = 24
        d = self.s.collect()
        self.assertEqual({r["id"]: r["total"] for r in d["shield"]["rows"] if r["total"]}, {"mail": 1, "ssh": 1, "web": 1})
        self.assertEqual(self.tool(d, "crowdsec")["banned"], 24)
        self.assertEqual(set(d["touched"]), {"203.0.113.3", "203.0.113.4", "203.0.113.5"})

    def waf(self, ip, at, action="Action: Intercepted (phase 2)\n"):
        when = time.strftime("%d/%b/%Y:%H:%M:%S.123456 +0000", time.gmtime(at))
        return f"--ab12cd34-A--\n[{when}] abc {ip} 5000 192.0.2.1 443\n--ab12cd34-B--\nGET / HTTP/1.1\nHost: shop.example.com\n\n--ab12cd34-H--\n{action}--ab12cd34-Z--\n\n"

    def test_waf_counts_only_what_it_blocked(self):
        self.s.write("/var/log/modsec_audit.log.1.gz", gzip.compress(self.waf("203.0.113.8", NOW - 86400).encode()))
        self.s.write("/var/log/modsec_audit.log", self.waf("203.0.113.9", NOW - 60) + self.waf("203.0.113.10", NOW - 50, ""))
        d = self.s.collect()
        self.assertEqual(self.row(d, "web")["total"], 2)
        self.assertEqual(self.row(d, "web")["by"], {"waf": 2})
        self.assertNotIn("shop", json.dumps(d))

    def test_missing_tools_are_named(self):
        self.s.missing.add("cscli")
        self.s.units.clear()
        d = self.s.collect()
        self.assertEqual({t["id"]: t["state"] for t in d["shield"]["tools"]}, {"fail2ban": "absent", "crowdsec": "absent", "waf": "absent"})

    def test_a_stopped_tool_is_red(self):
        self.f2b()
        self.s.units.discard("fail2ban")
        self.assertIn(("bad", "fail2ban is stopped"), self.levels(self.s.collect()))


class Health(Base):
    def test_updates_and_reboot(self):
        self.s.apt = "Inst libc6 [1] (2 Ubuntu:24.04/noble-security [amd64])\nInst vim [1] (2 Ubuntu:24.04/noble-updates [amd64])\nInst linux-image-9 (9 Ubuntu:24.04/noble-security [amd64])\n"
        self.s.write("/var/run/reboot-required", "x", NOW - 13 * 86400)
        self.s.write("/var/run/reboot-required.pkgs", "linux-base\nlibc6\nlibc6\n")
        d = self.s.collect()
        p = d["patch"]
        self.assertEqual((p["pending"], p["security"], p["reboot"]), (2, 1, NOW - 13 * 86400))
        self.assertEqual(p["pkgs"], ["libc6", "linux-base"])
        self.assertEqual(self.levels(d), [("warn", "1 security update to install"), ("warn", "Restart pending for 13 days")])

    def test_slow_checks_are_not_repeated_every_minute(self):
        self.s.collect()
        self.s.collect()
        self.assertEqual(sum(c[0] == "apt-get" for c in self.s.calls), 1)
        self.s.collect(1000)
        self.assertEqual(sum(c[0] == "apt-get" for c in self.s.calls), 2)

    def test_certificates(self):
        def cert(name, days, issuer="CN = Test CA"):
            end = time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(NOW + days * 86400 + 3600))
            self.s.write(name, name)
            self.s.certs[name] = f"notAfter={end}\nsubject=CN = shop.example.com\nissuer={issuer}\n"
        cert("/certs/a", 60)
        cert("/certs/b", 5)
        cert("/certs/c", -2)
        cert("/certs/self", -29, "CN = shop.example.com")
        self.s.write("/etc/nginx/conf.d/x.conf", 'ssl_certificate "/certs/a";\n  ssl_certificate /certs/b;\nssl_certificate_key /certs/k;\n# ssl_certificate /certs/no;\n')
        self.s.write("/var/www/vhosts/system/shop.example.com/conf/nginx.conf", "ssl_certificate /certs/a;\nssl_certificate /certs/c;\nssl_certificate /certs/self;\n")
        d = self.s.collect()
        self.assertEqual(d["certs"], {"days": [-2, 5, 60], "self": 1})
        self.assertEqual(self.levels(d), [("bad", "1 certificate in use has expired"), ("warn", "1 certificate expires within a week")])
        self.assertNotIn("shop", json.dumps(d))

    def imunify(self, scans=(), hits=(), ignored=()):
        p = self.s.path("/var/imunify360/imunify360.db")
        os.makedirs(os.path.dirname(p))
        c = sqlite3.connect(p)
        c.execute("create table malware_scans(completed integer, total_resources integer, path text, type text)")
        c.execute("create table malware_hits(malicious integer, status text, orig_file blob, resource_type text)")
        c.execute("create table malware_ignore_path(path text, resource_type text)")
        c.executemany("insert into malware_scans values(?,?,?,?)", scans)
        c.executemany("insert into malware_hits values(?,?,?,?)", hits)
        c.executemany("insert into malware_ignore_path values(?,?)", ignored)
        c.commit()
        c.close()
        self.s.write("/var/imunify360/files/sigs/v1/d.json", "{}", NOW - 2 * 86400)
        os.makedirs(self.s.path("/var/imunify360/files/sigs/v1/cache"))  # newer than the signatures
        self.s.write("/etc/sysconfig/imunify360/imunify360-merged.config", "A:\n  interval: day\nMALWARE_SCAN_SCHEDULE:\n  day_of_month: 25\n  hour: 3\n  interval: month\nB:\n  x: 1\n")
        self.s.units.add("imunify-antivirus")

    def test_imunify_that_never_scanned(self):
        self.imunify()
        d = self.s.collect()
        self.assertEqual((d["av"]["name"], d["av"]["scan"], d["av"]["infected"]), ("ImunifyAV", 0, 0))
        self.assertEqual(d["av"]["sigs"], NOW - 2 * 86400)
        self.assertEqual(d["av"]["plan"], "monthly, day 25")
        self.assertFalse([c for c in self.s.calls if "imunify" in c[0]])  # it would start the engine
        self.assertEqual(self.levels(d), [("warn", "ImunifyAV has no scan on record")])

    def test_imunify_findings(self):
        self.imunify([(NOW - 3600, 900, "/var/www/vhosts", "background")],
                     [(1, "found", b"/w/a.php", "file"), (1, "cleanup_done", b"/w/b.php", "file"), (0, "found", b"/w/c.php", "file")])
        d = self.s.collect()
        self.assertEqual((d["av"]["scan"], d["av"]["files"], d["av"]["infected"]), (NOW - 3600, 900, 1))
        self.assertEqual(self.levels(d), [("bad", "ImunifyAV: 1 infected file")])

    @unittest.skipIf(os.geteuid() == 0, "root ignores the read-only directory")
    # ---- scans planned in a crontab

    def monday(self, hours):
        """NOW, moved to so many hours after a Monday at 04:00."""
        t = time.localtime(NOW)
        return int(time.mktime((t.tm_year, t.tm_mon, t.tm_mday - t.tm_wday, 4 + hours, 0, 0, 0, 0, -1)))

    def planned(self, now, scan, line="0\t4\t*\t*\tmon\timunify-antivirus malware on-demand start --path /var/www/vhosts", written=NOW - 30 * 86400, f="/var/spool/cron/crontabs/root"):
        self.s.write(f, line + "\n", written)
        av = dict(zip(("plan", "days", "due"), pm.scan_jobs(self.s, now)), scan=scan)
        return av["plan"], pm.scan_late(av, now)

    def test_a_scan_planned_every_monday(self):
        now, day = self.monday(50), 86400
        self.assertEqual(self.planned(now, now - 49 * 3600), ("every Monday", ""))
        plan, late = self.planned(now, now - 5 * day)  # another scan on Friday does not hide it
        self.assertEqual(plan, "every Monday")
        self.assertRegex(late, r"^The antivirus scan of Monday \d+ \w+ did not run$")
        self.assertEqual(self.planned(self.monday(5), self.monday(-100))[1], "")  # it may still be running
        self.assertEqual(self.planned(now, now - 5 * day, written=now - 3600)[1], "")  # planned after that Monday
        self.assertEqual(self.planned(now, now - 9 * day, written=now - 3600)[1], "Last antivirus scan 9 days ago")

    def test_other_ways_to_plan_a_scan(self):
        now = self.monday(50)
        for line, want in (("30 2 * * * clamscan -r /var/www", "every day"), ("@weekly clamdscan /srv", "every Sunday"), ("5 1 * * 1,4 /usr/bin/clamscan /", "every Monday and Thursday"),
                           ("5 1 * * 1-5 clamscan /", "5 days a week"), ("# 0 4 * * 1 clamscan /", ""), ("0 4 1 * * clamscan /", ""), ("0 4 * * nope clamscan /", ""), ("0 4 * * 1 echo clamscanner", ""), ("clamscan", "")):
            self.assertEqual(self.planned(now, now - 60, line)[0], want, line)

    def test_the_planned_scan_replaces_the_monthly_one(self):
        self.imunify([(NOW - 3600, 9, "/w", "background")])
        self.s.write("/var/spool/cron/crontabs/root", "0 4 * * mon imunify-antivirus malware on-demand start --path /w\n", NOW - 90 * 86400)
        av = self.s.collect()["av"]
        self.assertEqual((av["plan"], av["own"], av["late"]), ("every Monday", "monthly, day 25", False))

    def test_imunify_ignored_files_are_counted_apart(self):
        self.imunify([(NOW - 3600, 9, "/w", "user")],
                     [(1, "found", b"/w/venv/a.so", "file"), (1, "found", b"/w/venv/\xff.so", "file"), (1, "found", b"/w/one.php", "file"),
                      (1, "found", b"/w/venv2/x.php", "file"), (1, "found", b"/w/venv/a.so", "db")],
                     [("/w/venv/", "file"), ("/w/one.php", "file")])
        d = self.s.collect()
        self.assertEqual((d["av"]["infected"], d["av"]["ignored"]), (2, 3))  # a sibling folder and a database are not covered
        self.assertEqual(self.levels(d), [("bad", "ImunifyAV: 2 infected files")])

    def test_imunify_only_ignored_files_raise_no_alarm(self):
        self.imunify([(NOW - 3600, 9, "/w", "user")], [(1, "found", b"/w/venv/a.so", "file")], [("/w/venv", "file")])
        d = self.s.collect()
        self.assertEqual((d["av"]["infected"], d["av"]["ignored"], d["alerts"]), (0, 1, []))

    def test_imunify_without_an_ignore_list(self):
        self.imunify([(NOW - 3600, 9, "/w", "user")], [(1, "found", b"/w/a.php", "file")])
        c = sqlite3.connect(self.s.path("/var/imunify360/imunify360.db"))
        c.execute("drop table malware_ignore_path")
        c.commit()
        c.close()
        self.assertEqual(self.s.collect()["av"]["infected"], 1)

    def test_imunify_scans_one_site_at_a_time(self):
        self.imunify([(NOW - 3700, 600, "/w/a", "user"), (NOW - 3650, 30, "/w/b", "user"), (NOW - 3600, 28, "/w/a/sub", "user"),
                      (NOW - 9000, 500, "/w/a", "user"), (NOW - 9 * 86400, 7000, "/w/old", "background"),
                      (NOW - 60, 1, "/w/a/upload.php", "realtime")])
        d = self.s.collect()
        self.assertEqual((d["av"]["scan"], d["av"]["files"]), (NOW - 3600, 630))

    def test_imunify_in_use_and_read_only(self):
        # inside the systemd sandbox a database in WAL mode does not open in place
        self.imunify()
        p = self.s.path("/var/imunify360/imunify360.db")
        c = sqlite3.connect(p)
        c.execute("pragma journal_mode=wal")
        c.execute("insert into malware_scans values(?, 5, '/w', 'user')", (NOW - 60,))
        c.commit()
        keep = {x: open(p + x, "rb") for x in ("", "-wal")}
        raw = {x: f.read() for x, f in keep.items()}
        for f in keep.values():
            f.close()
        c.close()
        for x, b in raw.items():
            with open(p + x, "wb") as f:
                f.write(b)
        os.chmod(os.path.dirname(p), 0o555)
        self.addCleanup(os.chmod, os.path.dirname(p), 0o755)
        self.assertEqual(self.s.collect()["av"]["scan"], NOW - 60)

    def test_clamav_and_none(self):
        self.assertEqual(self.s.collect()["av"], {"name": ""})
        self.s.write("/var/lib/clamav/daily.cld", "x", NOW - 30 * 86400)
        d = self.s.collect(1000)
        self.assertEqual((d["av"]["name"], d["av"]["scan"]), ("ClamAV", None))
        self.assertIn(("warn", "ClamAV signatures are 30 days old"), self.levels(d))


class Tripwire(Base):
    def changes(self, d):
        return [(c["level"], c["kind"], c["text"]) for c in d["trip"]["changes"]]

    def test_quiet_when_nothing_changes(self):
        for _ in range(4):
            d = self.s.collect()
        self.assertEqual((d["trip"]["changes"], d["alerts"]), ([], []))
        self.assertEqual(d["trip"]["watch"]["keys"], 1)

    def test_a_planted_root_key_is_red(self):
        self.s.collect()
        self.s.write("/root/.ssh/authorized_keys", f"ssh-ed25519 {KEY} laptop\nssh-rsa {KEY2} <b>x</b>\n")
        self.assertEqual(self.s.collect()["alerts"], [])  # must last two rounds
        d = self.s.collect()
        self.assertEqual(self.changes(d), [("bad", "keys", "SSH key added for root: bxb")])
        self.assertEqual(self.s.collect()["trip"]["changes"], d["trip"]["changes"])

    def test_new_admin_job_unit_port_and_preload(self):
        self.s.collect()
        self.s.write("/etc/passwd", self.s.text("/etc/passwd") + "toor:x:0:0::/root:/bin/sh\n")
        self.s.write("/etc/cron.d/up", "* * * * * root true\n")
        self.s.write("/etc/systemd/system/evil.service", "[Service]\n")
        self.s.write("/etc/ld.so.preload", "/lib/x.so\n")
        self.s.write("/etc/crontab", "changed\n")
        self.s.ports.append(("*:4444", "/system.slice/evil.service"))
        self.s.collect()
        got = self.changes(self.s.collect())
        for want in [("bad", "admins", "Administrator added: toor"), ("warn", "jobs", "Scheduled job added: /etc/cron.d/up"),
                     ("warn", "units", "System service added: evil.service"), ("bad", "preload", "Library preload added: /etc/ld.so.preload"),
                     ("warn", "jobs", "Scheduled job changed: /etc/crontab"), ("warn", "ports", "Open port added: 4444 (evil)")]:
            self.assertIn(want, got)

    def test_a_restart_that_closes_a_port_for_a_moment_is_quiet(self):
        self.s.collect()
        saved, self.s.ports = self.s.ports, []
        self.s.collect()
        self.s.ports = saved
        self.s.collect()
        self.assertEqual(self.s.collect()["trip"]["changes"], [])

    def test_own_units_and_ports_are_left_out_only_when_genuine(self):
        self.s.collect()
        self.s.write("/opt/atlas-ice/current/systemd/atlas-ice-new.service", "A")
        self.s.write("/etc/systemd/system/atlas-ice-new.service", "A")
        self.s.ports.append(("*:9999", "/system.slice/atlas-ice-lures.service"))
        self.s.collect()
        self.assertEqual(self.changes(self.s.collect()), [])
        self.s.write("/etc/systemd/system/atlas-ice-new.service", "tampered")
        self.s.collect()
        self.assertEqual(self.changes(self.s.collect()), [("warn", "units", "System service added: atlas-ice-new.service")])

    def test_a_failed_reading_is_not_a_removal(self):
        self.s.collect()
        self.s.missing.add("ss")
        self.s.collect()
        self.s.collect()
        self.s.missing.clear()
        self.s.collect()
        self.assertEqual(self.s.collect()["trip"]["changes"], [])

    def test_a_fifo_in_a_home_does_not_hang(self):
        os.makedirs(self.s.path("/home/ops/.ssh"))
        os.mkfifo(self.s.path("/home/ops/.ssh/authorized_keys"))
        self.assertEqual(self.s.collect()["trip"]["watch"]["keys"], 1)


class Files(Base):
    def test_modes_and_preview(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            pm.main(["preview"], self.s)
        self.assertEqual(json.loads(out.getvalue())["v"], 1)
        self.assertEqual(os.listdir(self.s.out), [])
        pm.main(["run"], self.s)
        self.assertEqual({f: oct(os.stat(os.path.join(self.s.out, f)).st_mode & 0o777) for f in os.listdir(self.s.out)},
                         {"perimeter.json": "0o640", "state.json": "0o600"})

    def test_ok_from_a_terminal(self):
        self.s.collect()
        self.s.accept(key=KEY2)
        self.assertEqual(len(self.s.collect()["alerts"]), 1)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            pm.main(["show"], self.s)
            pm.main(["ok"], self.s)
        self.assertIn("root from 198.51.100.7", out.getvalue())
        self.assertIn("Marked as seen: 1 change.", out.getvalue())
        with open(os.path.join(self.s.out, "perimeter.json")) as f:
            self.assertEqual(json.load(f)["alerts"], [])

    def test_damaged_state_starts_again_and_says_so(self):
        self.s.collect()
        with open(os.path.join(self.s.out, "state.json"), "w") as f:
            f.write("{oops")
        self.assertIn(("bad", "The memory of this monitor was damaged and starts again from now"), self.levels(self.s.collect()))

    def test_details_name_the_certificate(self):
        self.s.write("/certs/self", "x")
        self.s.certs["/certs/self"] = f"notAfter={time.strftime('%b %d %H:%M:%S %Y GMT', time.gmtime(NOW - 86400))}\nsubject=CN = a\nissuer=CN = a\n"
        self.s.write("/etc/nginx/nginx.conf", "ssl_certificate /certs/self;")
        self.s.collect()
        self.assertIn("/certs/self", pm.details(self.s))


if __name__ == "__main__":
    unittest.main()
