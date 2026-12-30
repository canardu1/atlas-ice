#!/usr/bin/env python3
"""ATLAS//ICE perimeter collector, run as root every minute by atlas-ice-perimeter.timer.

It watches the real systems of this server, not the traps: logins on the real SSH, what
fail2ban, CrowdSec and ModSecurity block, the antivirus, pending updates, certificates,
and changes to keys, administrators, open ports, scheduled jobs and services.

It only reads. It writes two files in its own directory, which belongs to root: a summary
the dashboard can read but not change, and its private memory. The summary never names
the sites hosted here. Everything found in logs was written by strangers: it is parsed,
checked and shortened, never run or shown as it is.

    perimeter.py run       collect once and write the summary (the timer does this)
    perimeter.py show      print the details in the terminal
    perimeter.py ok        "it was me": mark every change so far as seen
    perimeter.py preview   print the summary without writing anything
"""

import base64
import binascii
import calendar
import contextlib
import fcntl
import glob
import gzip
import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

HOUR, DAY = 3600, 86400
HOURS = 168
SLOW = 15 * 60  # updates, antivirus, certificates
SCAN_GRACE = 12 * HOUR  # a full scan of a big server takes hours
MAX_IPS = 5000
SERVICES = [("ssh", "SSH"), ("web", "Websites"), ("mail", "Mail"), ("panel", "Server panel"), ("ftp", "FTP"), ("repeat", "Repeat offenders"), ("other", "Other")]


class System:
    """The server as the collector sees it. The tests replace it with a fake one."""

    def __init__(self, root="", out=None):
        self.root = root
        self.out = out or os.environ.get("ATLAS_PERIMETER", "/var/lib/atlas-ice-perimeter")

    def now(self):
        return int(time.time())

    def path(self, p):
        return self.root + p

    def has(self, cmd):
        return shutil.which(cmd) is not None

    def run(self, *cmd, timeout=30):
        """Output of a command, or None when it is missing or fails."""
        env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "LC_ALL": "C.UTF-8", "TZ": "UTC"}
        try:
            r = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired):
            return None
        # systemctl is-active answers "inactive" with a failing exit code
        return r.stdout.decode("utf-8", "replace") if r.returncode == 0 or cmd[0] == "systemctl" else None

    def read(self, p, limit=256 * 1024, tail=False):
        """A plain file, or None. Never blocks on a pipe someone left in the way."""
        try:
            fd = os.open(self.path(p), os.O_RDONLY | os.O_NONBLOCK)
        except OSError:
            return None
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return None
        with os.fdopen(fd, "rb") as f:
            if tail and st.st_size > limit:
                f.seek(st.st_size - limit)
            return f.read(limit)

    def text(self, p, **kw):
        b = self.read(p, **kw)
        return None if b is None else b.decode("utf-8", "replace")

    def glob(self, pattern):
        return sorted(p[len(self.root):] for p in glob.glob(self.path(pattern), recursive=True))

    def mtime(self, p):
        try:
            return int(os.stat(self.path(p)).st_mtime)
        except OSError:
            return 0

    def active(self, *units):
        return any((self.run("systemctl", "is-active", u) or "").strip() == "active" for u in units)

    @contextlib.contextmanager
    def db(self, p):
        """A copy of a SQLite file: in the sandbox, one in WAL mode does not open in place."""
        with tempfile.TemporaryDirectory(prefix="perimeter-") as d:
            for x in ("", "-wal"):
                b = self.read(p + x, limit=128 << 20)
                if b is None and not x:
                    raise sqlite3.OperationalError("cannot be read")
                if b:
                    with open(os.path.join(d, "db" + x), "wb") as f:
                        f.write(b)
            c = sqlite3.connect(os.path.join(d, "db"))
            try:
                yield c
            finally:
                c.close()


def clean(s, n=40):
    return re.sub(r"[^A-Za-z0-9@._+-]", "", str(s))[:n]


def clean_ip(s):
    try:
        ip = ipaddress.ip_address(s)
        return str(getattr(ip, "ipv4_mapped", None) or ip)
    except ValueError:
        return ""


def network(ip):
    return str(ipaddress.ip_network((ip, 16 if ipaddress.ip_address(ip).version == 4 else 48), strict=False))


def plural(n, one, many=None):
    return f"{n} {one if n == 1 else many or one + 's'}"


def digest(b):
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode()).hexdigest()[:24]


# ---------------------------------------------------------------- memory

def new_state(now):
    return {"v": 1, "since": now, "cursor": {}, "hours": {}, "pids": {}, "logins": {}, "known": None,
            "base": {}, "pending": {}, "changes": [], "slow": {}, "ips": {}, "refused": {}}


def load_state(s):
    path = os.path.join(s.out, "state.json")
    try:
        with open(path) as f:
            st = json.load(f)
        if "refused" not in st:  # written before the page listed them: begin with what is known
            st["refused"] = {ip: list(v["ssh"]) for ip, v in st["ips"].items() if "ssh" in v}
        if st["v"] != 1 or set(new_state(0)) - set(st):
            raise ValueError
        return st
    except FileNotFoundError:
        return new_state(s.now())
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        st = new_state(s.now())
        add_change(st, s.now(), "bad", "monitor", "The memory of this monitor was damaged and starts again from now")
        return st


def save(s, name, data, mode):
    fd, tmp = tempfile.mkstemp(dir=s.out, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, separators=(",", ":"))
        try:  # the directory belongs to root:atlas-ice, also when this runs from a terminal
            os.chown(tmp, -1, os.stat(s.out).st_gid)
        except OSError:
            pass
        os.chmod(tmp, mode)
        os.replace(tmp, os.path.join(s.out, name))
    except BaseException:
        os.unlink(tmp)
        raise


def add_change(st, now, level, kind, text, detail=""):
    st["changes"].append({"t": now, "level": level, "kind": kind, "text": text, "detail": detail, "ack": False})


def count(st, t, key, n=1):
    h = st["hours"].setdefault(str(int(t) // HOUR), {})
    h[key] = h.get(key, 0) + n


def tally(d, k, t, n=1):
    e = d.setdefault(k, [0, int(t), 0])  # times, first, last
    e[0] += n
    e[1], e[2] = min(e[1], int(t)), max(e[2], int(t))


def touch(st, ip, svc, t):
    tally(st["ips"].setdefault(ip, {}), svc, t)


def window(st, now, src, read):
    """Hand read() the part of a log not seen yet. If it fails, the next run tries again."""
    since, until = st["cursor"].get(src, now - HOURS * HOUR), now - 2
    if until <= since:
        return True
    ok = read(since, until)
    if ok:
        st["cursor"][src] = until
    return ok


# ---------------------------------------------------------------- accounts

class Accounts:
    def __init__(self, s):
        self.ok, self.users, self.hosted, self.admins = False, [], set(), {}
        pw, gr = s.text("/etc/passwd"), s.text("/etc/group")
        if not pw or gr is None:
            return
        self.ok = True
        for line in pw.splitlines():
            f = line.split(":")
            if len(f) < 7:
                continue
            name, uid, home, shell = f[0], f[2], f[5], f[6]
            self.users.append((name, home, not re.search(r"(nologin|false|sync)$", shell)))
            if home.startswith("/var/www/vhosts/"):
                self.hosted.add(name)
            if uid == "0":
                self.admins["uid0:" + name] = self.who(name)
        for line in gr.splitlines():
            f = line.split(":")
            if len(f) >= 4 and f[0] in ("sudo", "wheel", "admin"):
                for u in filter(None, f[3].split(",")):
                    self.admins[f"{f[0]}:{u}"] = f"{self.who(u)} ({f[0]})"

    def who(self, name):
        return "hosted user" if name in self.hosted else clean(name, 32) or "?"

    def is_admin(self, name):
        return any(k.split(":", 1)[1] == name for k in self.admins)


def ssh_keys(s, acc):
    """Every key that opens an account: [(user, fingerprint, comment, path)]."""
    out, seen = [], set()
    for name, home, _ in acc.users:
        for f in (".ssh/authorized_keys", ".ssh/authorized_keys2"):
            p = os.path.join("/", home, f)
            if p in seen:
                continue
            seen.add(p)
            for line in (s.text(p) or "").splitlines():
                m = re.search(r"(?:^|\s)(?:ssh-|ecdsa-|sk-)\S+\s+([A-Za-z0-9+/=]{16,})\s*(.*)$", line)
                if not m or line.lstrip().startswith("#"):
                    continue
                try:
                    blob = base64.b64decode(m[1], validate=True)
                except (binascii.Error, ValueError):
                    continue
                fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
                out.append((name, fp, clean(m[2]), p))
    return out


# ---------------------------------------------------------------- the real SSH

ACCEPT = re.compile(r"^Accepted (\S+) for (.*) from (\S+) port \d+(?: ssh2)?(?:: \S+ (SHA256:[A-Za-z0-9+/]+))?")
FAILED = re.compile(r"^Failed (?:password|publickey|keyboard-interactive/pam) for .* from (\S+) port \d+")
TRIED = re.compile(r"^(?:Invalid user .* from|(?:Connection (?:closed|reset) by|Disconnected from) (?:authenticating|invalid) user .*) (\S+) port \d+")


def read_ssh(s, st, now, acc, keys):
    allowed = []
    for e in re.findall(r"^ALLOWLIST=(.*)$", s.text("/etc/atlas-ice/atlas-ice.env") or "", re.M)[-1:]:
        for a in e.split(","):
            try:
                allowed.append(ipaddress.ip_network(a.strip(), strict=False))
            except ValueError:
                pass
    label = {fp: c for u, fp, c, _ in keys if u not in acc.hosted}
    learning = st["known"] is None
    known = st["known"] or {"ids": [], "nets": []}

    def login(t, method, user, ip, fp):
        who = acc.who(user)
        how = fp or "password:" + clean(user, 32)
        count(st, t, "ok")
        k = "|".join((clean(user, 32), ip, how))
        l = st["logins"].setdefault(k, {"user": who, "ip": ip, "label": (label.get(fp) or fp[7:19]) if fp else "password", "n": 0, "first": int(t), "mark": "", "at": 0})
        l["n"], l["last"] = l["n"] + 1, int(t)
        net = network(ip)
        if not learning:
            if how not in known["ids"]:
                l["mark"], l["at"] = "new", now
                add_change(st, int(t), "bad", "login", f"Login as {who} with " + ("a key never seen before" if fp else "a password"), f"{clean(user, 32)} from {ip}, {how}")
            elif net not in known["nets"] and not any(ipaddress.ip_address(ip) in a for a in allowed):
                l["mark"], l["at"] = "net", now
                add_change(st, int(t), "warn", "login", f"Login as {who} from a new network", f"{clean(user, 32)} from {ip}, {how}")
        for lst, x in ((known["ids"], how), (known["nets"], net)):
            if x not in lst:
                lst.append(x)

    def read(since, until):
        out = s.run("journalctl", "-t", "sshd", "-t", "sshd-session", "-o", "json", "--output-fields=MESSAGE,_UID,_PID", "--no-pager",
                    "--since", f"@{int(since)}", timeout=60)
        if out is None:
            return False
        for line in out.splitlines():
            try:
                e = json.loads(line)
                t, msg, pid, uid = int(e["__REALTIME_TIMESTAMP"]) / 1e6, e["MESSAGE"], e["_PID"], e["_UID"]
            except (ValueError, KeyError, TypeError):
                continue
            # any local user can write "Accepted publickey" with logger: the journal records who did
            if uid != "0" or not isinstance(msg, str) or not since < t <= until:
                continue
            if m := ACCEPT.match(msg):
                ip = clean_ip(m[3])
                if ip:
                    login(t, m[1], m[2], ip, m[4] or "")
                continue
            m = FAILED.match(msg)
            failed = bool(m)
            m = m or TRIED.match(msg)
            ip = clean_ip(m[1]) if m else ""
            if not ip:
                continue
            # one connection leaves several lines: count its password tries, or 1 if it made none
            p = st["pids"].setdefault(str(pid), [0, 0, 0])
            p[0] += failed
            p[2] = int(t)
            n = max(1, p[0]) - p[1]
            if n > 0:
                p[1] += n
                count(st, t, "fail", n)
                touch(st, ip, "ssh", t)
                tally(st["refused"], ip, t, n)
        return True

    ok = window(st, now, "ssh", read)
    if ok:
        st["known"] = known
    st["pids"] = {k: v for k, v in st["pids"].items() if v[2] > now - 2 * HOUR}
    st["logins"] = dict(sorted(((k, l) for k, l in st["logins"].items() if l["last"] > now - HOURS * HOUR or l["mark"] == "new"), key=lambda x: -x[1]["last"])[:200])
    return ok


# ---------------------------------------------------------------- shields

def service_of(name):
    """The service a fail2ban jail or a CrowdSec scenario protects."""
    n = name.lower()
    for svc, pat in (("repeat", r"recidive|permanent|one-week"), ("panel", r"panel|webmin|cpanel"),
                     ("mail", r"postfix|dovecot|roundcube|horde|smtp|imap|pop3|exim|sasl|mail"), ("ftp", r"ftp"), ("ssh", r"ssh"),
                     ("web", r"http|apache|nginx|modsec|wordpress|php|bot|web|cve|rce|sqli|xss|traversal|crawl|backdoor|probing|admin")):
        if re.search(pat, n):
            return svc
    return "other"


def is_trap(scenario):
    return scenario.startswith("atlas-ice/") or "endlessh" in scenario


def block(st, t, svc, tool, ip):
    count(st, t, f"b:{svc}:{tool}")
    ip = clean_ip(ip)
    if ip:
        touch(st, ip, svc if svc != "repeat" else "other", t)


def read_fail2ban(s, st, now):
    p = "/var/lib/fail2ban/fail2ban.sqlite3"
    tool = {"id": "fail2ban", "name": "fail2ban", "state": "absent", "banned": 0, "ok": True}
    exists = os.path.exists(s.path(p))
    if s.active("fail2ban"):
        tool["state"] = "on"
    elif exists or s.has("fail2ban-client"):
        tool["state"] = "off"
    if not exists:
        return tool

    def read(since, until):
        try:
            with s.db(p) as c:
                for jail, ip, t in c.execute("select jail, ip, timeofban from bans where timeofban > ? and timeofban <= ?", (since, until)):
                    block(st, t, service_of(jail), "fail2ban", ip or "")
                tool["banned"] = c.execute("select count(distinct ip) from bips where bantime < 0 or timeofban + bantime > ?", (now,)).fetchone()[0]
            return True
        except sqlite3.Error:
            return False
    tool["ok"] = window(st, now, "fail2ban", read)
    return tool


def read_crowdsec(s, st, now):
    tool = {"id": "crowdsec", "name": "CrowdSec", "state": "absent", "banned": 0, "ok": True}
    if not s.has("cscli"):
        return tool
    tool["state"] = "on" if s.active("crowdsec") else "off"

    def read(since, until):
        out = s.run("cscli", "alerts", "list", "-l", "0", "--since", f"{int(now - since) + 120}s", "-o", "json")
        try:
            for a in json.loads(out or "") or []:
                sc, src = str(a.get("scenario", "")), a.get("source") or {}
                t = calendar.timegm(time.strptime(str(a["created_at"])[:19], "%Y-%m-%dT%H:%M:%S"))
                if src.get("scope") in ("Ip", "Range") and not is_trap(sc) and since < t <= until:
                    block(st, t, service_of(sc.split("/")[-1]), "crowdsec", str(src.get("ip") or src.get("value") or ""))
            return True
        except (ValueError, KeyError, TypeError, AttributeError):
            return False
    tool["ok"] = window(st, now, "crowdsec", read)
    try:
        tool["banned"] = sum(len(a.get("decisions") or []) for a in json.loads(s.run("cscli", "decisions", "list", "-l", "0", "-o", "json") or "") or [])
    except (ValueError, AttributeError, TypeError):
        tool["ok"] = False
    return tool


def read_waf(s, st, now, engine):
    tool = {"id": "waf", "name": "ModSecurity", "state": "absent", "banned": None, "ok": True}
    files = [f for d in ("", "/apache2", "/httpd", "/nginx") for f in s.glob(f"/var/log{d}/modsec_audit.log*") if re.search(r"log(\.\d+)?(\.gz)?$", f)]
    if not files:
        return tool
    tool["state"] = engine

    def read(since, until):
        for f in files:
            if s.mtime(f) < since:
                continue
            raw = s.read(f, limit=16 << 20, tail=not f.endswith(".gz"))
            if raw is None:
                continue
            if f.endswith(".gz"):
                try:
                    raw = gzip.GzipFile(fileobj=io.BytesIO(raw)).read(16 << 20)
                except (OSError, EOFError):
                    continue
            for part in re.split(rb"(?m)^--[0-9a-fA-F]+-A--\r?\n", raw)[1:]:
                m = re.match(rb"\[(\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d)(?:\.\d+)? ([+-]\d{4})\] \S+ (\S+)", part)
                h = re.search(rb"(?m)^--[0-9a-fA-F]+-H--\r?\n", part)  # section H is the server's own account
                if not m or not h or not re.search(rb"(?m)^Action: Intercepted", part[h.end():]):
                    continue
                try:
                    t = calendar.timegm(time.strptime(m[1].decode(), "%d/%b/%Y:%H:%M:%S"))
                except ValueError:
                    continue
                z = m[2].decode()
                t -= (1 if z[0] == "+" else -1) * (int(z[1:3]) * HOUR + int(z[3:]) * 60)
                if since < t <= until:
                    block(st, t, "web", "waf", m[3].decode("ascii", "replace"))
        return True
    window(st, now, "waf", read)
    return tool


# ---------------------------------------------------------------- slow checks

def check_patch(s, now):
    out = s.run("apt-get", "-s", "-o", "Debug::NoLocking=1", "--with-new-pkgs", "upgrade", timeout=120)
    inst = re.findall(r"^Inst \S+ \[.*$", out or "", re.M)  # with the old version: new packages come along with a kernel
    auto = s.text("/etc/apt/apt.conf.d/20auto-upgrades") or ""
    pkgs = {clean(x) for x in (s.text("/var/run/reboot-required.pkgs") or "").splitlines()} - {""}
    return {"ok": out is not None, "pending": len(inst), "security": sum(bool(re.search(r"-security|Debian-Security", x)) for x in inst),
            "checked": s.mtime("/var/lib/apt/periodic/update-success-stamp"), "auto": bool(re.search(r'Unattended-Upgrade\s+"[1-9]', auto)),
            "reboot": s.mtime("/var/run/reboot-required"), "pkgs": sorted(pkgs)[:20]}


def check_certs(s, now):
    paths = set()
    for pat in ("/etc/nginx/**/*.conf", "/etc/nginx/sites-enabled/*", "/var/www/vhosts/system/*/conf/nginx.conf", "/etc/sw-cp-server/**/*.conf"):
        for f in s.glob(pat):
            for c in re.findall(r'^\s*ssl_certificate\s+"?([^";\n]+)"?\s*;', s.text(f, limit=4 << 20) or "", re.M):
                paths.add(os.path.join("/etc/nginx", c.strip()))
    for f in s.glob("/etc/apache2/sites-enabled/*"):
        paths.update(c for c in re.findall(r'^\s*SSLCertificateFile\s+"?([^"\s]+)', s.text(f) or "", re.M) if c.startswith("/"))
    out, seen = [], set()
    for p in sorted(paths)[:500]:
        raw = s.read(p)
        if not raw or digest(raw) in seen:
            continue
        seen.add(digest(raw))
        info = dict(l.split("=", 1) for l in (s.run("openssl", "x509", "-noout", "-enddate", "-subject", "-issuer", "-in", s.path(p)) or "").splitlines() if "=" in l)
        try:
            end = calendar.timegm(time.strptime(info["notAfter"], "%b %d %H:%M:%S %Y %Z"))
        except (KeyError, ValueError):
            continue
        out.append({"path": p, "end": end, "self": info.get("subject") == info.get("issuer")})
    return out


WEEKDAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]
SCANNER = r"\bimunify(?:-antivirus|360-agent)\s+malware\s+on-demand\s+start\b|\bclamd?scan\b"
CRON_NAMES = {"@weekly": "0 0 * * 0", "@daily": "0 0 * * *", "@midnight": "0 0 * * *"}


def cron_days(field):
    """The days of the week in a crontab field, Sunday = 0. None for what we do not read."""
    def one(x):
        return int(x) if re.fullmatch("[0-7]", x) else [d[:3].lower() for d in WEEKDAYS].index(x.lower())
    out = set()
    try:
        for part in ("0-6" if field == "*" else field).split(","):
            a, _, z = part.partition("-")
            out.update(d % 7 for d in range(one(a), one(z or a) + 1))
    except ValueError:
        return None
    return out or None


def scan_jobs(s, now):
    """Full scans started from a crontab, which the antivirus itself knows nothing about."""
    plan, days_a_week, due = "", 0, 0
    for f in ["/etc/crontab", "/var/spool/cron/root", "/var/spool/cron/crontabs/root"] + s.glob("/etc/cron.d/*"):
        for line in (s.text(f) or "").splitlines():
            if line.lstrip().startswith("#") or not re.search(SCANNER, line):
                continue
            word, _, rest = line.strip().partition(" ")
            p = f"{CRON_NAMES[word]} {rest}".split() if word in CRON_NAMES else line.split()
            days = cron_days(p[4]) if len(p) > 5 and p[2:4] == ["*", "*"] else None
            if not days or len(days) <= days_a_week:
                continue
            days_a_week = len(days)
            plan = "every day" if len(days) == 7 else "every " + " and ".join(WEEKDAYS[d] for d in sorted(days)) if len(days) < 3 else f"{len(days)} days a week"
            due = 0
            if p[0].isdigit() and p[1].isdigit():
                t = time.localtime(now)
                past = (time.mktime((t.tm_year, t.tm_mon, t.tm_mday - i, int(p[1]), int(p[0]), 0, 0, 0, -1)) for i in range(9))
                due = next((int(x) for x in past if x <= now - SCAN_GRACE and (time.localtime(x).tm_wday + 1) % 7 in days), 0)
                if due < s.mtime(f):  # written after that day: it could not have run
                    due = 0
    return plan, days_a_week, due


def scan_late(av, now):
    """Why the last full scan is too old, or nothing."""
    if not av.get("scan"):
        return ""
    if av.get("due", 0) > av["scan"]:
        return f"The antivirus scan of {time.strftime('%A %-d %B', time.localtime(av['due']))} did not run"
    days = (now - av["scan"]) // DAY
    return f"Last antivirus scan {days} days ago" if days > (8 if av.get("days") else 40) else ""


def check_av(s, now):
    av = av_engine(s, now)
    if av["name"]:
        plan, av["days"], av["due"] = scan_jobs(s, now)
        if plan:
            av["own"], av["plan"] = av["plan"] if av["plan"] != "off" else "", plan
    return av


def av_engine(s, now):
    p = "/var/imunify360/imunify360.db"
    if os.path.exists(s.path(p)):
        av = {"name": "ImunifyAV", "on": s.active("imunify-antivirus.service", "imunify-antivirus.socket"), "live": s.active("imunify-realtime-av.service"),
              "scan": None, "files": 0, "infected": None, "ignored": 0, "sigs": max([s.mtime(f) for f in s.glob("/var/imunify360/files/sigs/*/*") if os.path.isfile(s.path(f))] or [0]), "plan": ""}
        try:
            with s.db(p) as c:
                # one round is one scan per site; checks of a single uploaded file are not a scan
                rows = c.execute("select completed, total_resources, path from malware_scans where completed > 0 and type in ('on-demand', 'background', 'user') order by completed desc limit 5000").fetchall()
                av["scan"], seen = int(rows[0][0]) if rows else 0, {}
                for t, n, path in rows:
                    if t > av["scan"] - 86400:
                        seen.setdefault((path or "").rstrip("/") + "/", int(n or 0))
                av["files"] = sum(n for p1, n in seen.items() if not any(p1 != p2 and p1.startswith(p2) for p2 in seen))
                # a file in the ignore list stays in the archive: the owner has judged it, so it is told apart
                try:
                    skip = [(p1.rstrip("/") + "/", kind) for p1, kind in c.execute("select path, resource_type from malware_ignore_path")]
                except sqlite3.Error:
                    skip = []
                hits = [(os.fsdecode(f) + "/", kind) for f, kind in c.execute("select orig_file, resource_type from malware_hits where malicious = 1 and status not in ('cleanup_done', 'cleanup_removed')")]
                av["ignored"] = sum(any(kind == k and f.startswith(p1) for p1, k in skip) for f, kind in hits)
                av["infected"] = len(hits) - av["ignored"]
        except sqlite3.Error:
            pass
        # its own command line would wake the engine every time: read the settings file instead
        cfg = re.search(r"(?m)^MALWARE_SCAN_SCHEDULE:\n((?:[ \t]+.*\n?)+)", s.text("/etc/sysconfig/imunify360/imunify360-merged.config") or "")
        plan = dict(re.findall(r"(\w+):\s*(\w+)", cfg[1])) if cfg else {}
        if plan:
            av["plan"] = {"month": f"monthly, day {clean(plan.get('day_of_month', '?'), 2)}", "week": "weekly", "day": "daily"}.get(plan.get("interval"), "off")
        return av
    sigs = max(s.mtime("/var/lib/clamav/daily.cld"), s.mtime("/var/lib/clamav/daily.cvd"))
    if sigs:
        # ClamAV keeps no record of its scans: what is unknown stays unknown
        return {"name": "ClamAV", "on": None, "live": s.active("clamav-clamonacc.service"), "scan": None, "files": 0, "infected": None, "sigs": sigs, "plan": ""}
    return {"name": ""}


def slow_checks(s, st, now):
    if st["slow"].get("t", 0) + SLOW > now:
        return st["slow"]
    conf = dict(l.split(" ", 1) for l in (s.run("sshd", "-T") or "").splitlines() if " " in l)
    engines = {m for f in s.glob("/etc/apache2/**/*.conf") + s.glob("/etc/httpd/**/*.conf")
               for m in re.findall(r"^\s*SecRuleEngine\s+(\w+)", s.text(f, limit=4 << 20) or "", re.M | re.I)}
    st["slow"] = {"t": now, "patch": check_patch(s, now), "certs": check_certs(s, now), "av": check_av(s, now),
                  "waf": "on" if not engines or any(e.lower() == "on" for e in engines) else "off",
                  "sshd": {"port": clean(conf.get("port", ""), 5), "password": conf.get("passwordauthentication") == "yes" if conf else None,
                           "root": clean(conf.get("permitrootlogin", ""), 24)}}
    return st["slow"]


# ---------------------------------------------------------------- tripwire

NOUN = {"keys": "SSH key", "admins": "Administrator", "users": "Login account", "ports": "Open port", "jobs": "Scheduled job",
        "units": "System service", "sshd": "SSH setting", "preload": "Library preload"}


def inert(b):
    """A cron file without comments: Plesk rewrites the date in them."""
    return b"\n".join(l for l in b.splitlines() if l.strip() and (l.startswith(b"#!") or not l.lstrip().startswith(b"#")))


def survey(s, acc, keys):
    """What is there now: {kind: {id: [digest, label, level]}}. A kind that cannot be read is left out."""
    now = {}
    if acc.ok:
        now["keys"] = {f"{u}|{fp}": ["", f"{acc.who(u)}" + ("" if u in acc.hosted else f": {c or fp[7:19]}"), "bad" if acc.is_admin(u) else "warn"] for u, fp, c, _ in keys}
        now["admins"] = {k: ["", v, "bad"] for k, v in acc.admins.items()}
        for f in ["/etc/sudoers"] + s.glob("/etc/sudoers.d/*"):
            if (b := s.read(f)) is not None:
                now["admins"][f] = [digest(b), clean_path(f), "bad"]
        now["users"] = {u: ["", acc.who(u), "warn"] for u, _, shell in acc.users if shell}
    out = s.run("ss", "-Hltn", "--cgroup") or s.run("ss", "-Hltn")
    if out is not None:
        now["ports"] = {}
        for line in out.splitlines():
            f = line.split()
            if len(f) < 4 or re.match(r"127\.|\[::1\]|\[::ffff:127\.", f[3]) or "%lo:" in f[3]:
                continue
            m = re.search(r"cgroup:(\S+)", line)
            group = m[1] if m else ""
            if re.match(r"/system\.slice/atlas-ice-[a-z]+\.service", group):
                continue  # only root can start a process in that group
            port = f[3].rsplit(":", 1)[-1]
            port = "high port" if port.isdigit() and int(port) >= 32768 else clean(port, 5)
            unit = clean(re.sub(r"[0-9a-f]{12,}|\d+", "N", os.path.basename(group).rsplit(".", 1)[0]), 40)
            now["ports"][f"{port}/{unit}"] = ["", port + (f" ({unit})" if unit else ""), "warn"]
    now["jobs"] = {}
    for pat in ("/etc/crontab", "/etc/anacrontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*", "/etc/cron.monthly/*",
                "/var/spool/cron/*", "/var/spool/cron/crontabs/*"):
        for f in s.glob(pat):
            if (b := s.read(f)) is not None:
                label = f"crontab of {acc.who(os.path.basename(f))}" if f.startswith("/var/spool/") else clean_path(f)
                now["jobs"][f] = [digest(inert(b)), label, "warn"]
    now["units"] = {}
    for f in s.glob("/etc/systemd/system/*") + s.glob("/etc/systemd/system/*.d/*.conf"):
        if os.path.islink(s.path(f)):
            b = os.readlink(s.path(f)).encode()
        elif (b := s.read(f)) is None:
            continue
        name = f[len("/etc/systemd/system/"):]
        if name.startswith("atlas-ice-") and b == s.read("/opt/atlas-ice/current/systemd/" + name):
            continue
        now["units"][f] = [digest(b), clean_path(name), "warn"]
    now["sshd"] = {f: [digest(inert(b)), clean_path(f), "warn"] for f in ["/etc/ssh/sshd_config"] + s.glob("/etc/ssh/sshd_config.d/*.conf") if (b := s.read(f)) is not None}
    now["preload"] = {f: [digest(b), f, "bad"] for f in ["/etc/ld.so.preload"] if (b := s.read(f)) is not None}
    return now


def clean_path(p):
    return re.sub(r"[^A-Za-z0-9@._+/-]", "", p)[:80]


def compare(st, now, kinds):
    for kind, cur in kinds.items():
        if kind not in st["base"]:
            st["base"][kind] = cur
            continue
        base, before, wait = st["base"][kind], st["pending"].get(kind, {}), {}
        for i in sorted(set(base) | set(cur)):
            old, new = base.get(i), cur.get(i)
            if old and new and old[0] == new[0]:
                continue
            seen = new[0] if new else None
            if i not in before or before[i] != seen:  # a restart or an update in progress: look again next time
                wait[i] = seen
                continue
            what = "changed" if old and new else "added" if new else "removed"
            _, label, level = new or old
            sep = " for " if kind == "keys" else ": "
            add_change(st, now, level if new else "warn", kind, f"{NOUN[kind]} {what}{sep}{label}", i)
            if new:
                base[i] = new
            else:
                del base[i]
        st["pending"][kind] = wait


# ---------------------------------------------------------------- summary

def alerts_of(st, now, ssh_ok, tools, slow):
    out = []

    def add(level, text):
        out.append({"level": level, "text": text})
    for c in st["changes"]:
        if not c["ack"] and (c["level"] == "bad" or c["t"] > now - DAY):
            add(c["level"], c["text"])
    if not ssh_ok:
        add("warn", "The log of the real SSH cannot be read")
    for t in tools:
        if t["state"] == "off":
            add("bad", f"{t['name']} is " + ("only watching, not blocking" if t["id"] == "waf" else "stopped"))
        elif not t["ok"]:
            add("warn", f"{t['name']} cannot be read")
    av = slow["av"]
    if av["name"]:
        old = (now - av["sigs"]) // DAY if av["sigs"] else 0
        if av["on"] is False:
            add("bad", f"{av['name']} is stopped")
        if av["infected"]:
            add("bad", f"{av['name']}: {plural(av['infected'], 'infected file')}")
        if av["scan"] == 0:
            add("warn", f"{av['name']} has no scan on record")
        elif late := scan_late(av, now):
            add("warn", late)
        if old > 7:
            add("warn", f"{av['name']} signatures are {old} days old")
    p = slow["patch"]
    if p["security"]:
        add("warn", plural(p["security"], "security update") + " to install")
    if p["reboot"]:
        d = (now - p["reboot"]) // DAY
        add("warn", "Restart pending " + (f"for {plural(d, 'day')}" if d > 0 else "since today"))
    if p["checked"] and p["checked"] < now - 7 * DAY:
        add("warn", f"No update check for {(now - p['checked']) // DAY} days")
    days = [(c["end"] - now) // DAY for c in slow["certs"] if not c["self"]]
    if n := sum(d < 0 for d in days):
        add("bad", plural(n, "certificate in use has expired", "certificates in use have expired"))
    if n := sum(0 <= d <= 7 for d in days):
        add("warn", plural(n, "certificate expires", "certificates expire") + " within a week")
    return sorted(out, key=lambda a: a["level"] != "bad")


def summary(st, now, ssh_ok, tools, slow):
    first = now // HOUR - HOURS + 1
    hours = [st["hours"].get(str(first + i), {}) for i in range(HOURS)]
    rows = []
    for svc, name in SERVICES:
        by = {}
        for h in hours:
            for k, n in h.items():
                if k.startswith(f"b:{svc}:"):
                    by[k.split(":")[2]] = by.get(k.split(":")[2], 0) + n
        rows.append({"id": svc, "name": name, "total": sum(by.values()), "by": by, "hours": [sum(n for k, n in h.items() if k.startswith(f"b:{svc}:")) for h in hours]})
    own = {l["ip"] for l in st["logins"].values()}
    logins = [{**{k: l[k] for k in ("user", "ip", "label", "n", "first", "last")}, "mark": l["mark"] if l["mark"] == "new" or l["at"] > now - DAY else ""} for l in st["logins"].values()]
    return {
        "v": 1, "now": now, "since": st["since"],
        "ssh": {"ok": ssh_ok, **slow["sshd"], "first": first * HOUR, "hours": [[h.get("ok", 0), h.get("fail", 0)] for h in hours],
                "ok7": sum(h.get("ok", 0) for h in hours), "fail7": sum(h.get("fail", 0) for h in hours),
                "fail24": sum(h.get("fail", 0) for h in hours[-24:]), "logins": sorted(logins, key=lambda l: (l["mark"] != "new", -l["last"]))[:30]},
        "shield": {"tools": [{k: v for k, v in t.items() if k != "ok"} for t in tools], "rows": rows},
        "av": {**slow["av"], "late": bool(scan_late(slow["av"], now))} if slow["av"]["name"] else slow["av"], "patch": slow["patch"],
        "certs": {"days": sorted((c["end"] - now) // DAY for c in slow["certs"] if not c["self"]), "self": sum(c["self"] for c in slow["certs"])},
        "trip": {"watch": {k: len(v) for k, v in st["base"].items()},
                 "changes": [{k: c[k] for k in ("t", "level", "kind", "text", "ack")} for c in reversed(st["changes"])][:60]},
        "touched": {ip: v for ip, v in st["ips"].items() if ip not in own},
        # who the real SSH turned away: times, first, last, and 1 if the same address also logged in
        "refused": {ip: [*v, int(ip in own)] for ip, v in st["refused"].items()},
        "alerts": alerts_of(st, now, ssh_ok, tools, slow),
    }


def collect(s, write=True):
    now, st = s.now(), load_state(s)
    acc = Accounts(s)
    keys = ssh_keys(s, acc)
    slow = slow_checks(s, st, now)
    ssh_ok = read_ssh(s, st, now, acc, keys)
    tools = [read_fail2ban(s, st, now), read_crowdsec(s, st, now), read_waf(s, st, now, slow["waf"])]
    compare(st, now, survey(s, acc, keys))

    old = now - HOURS * HOUR
    st["hours"] = {h: v for h, v in st["hours"].items() if int(h) > now // HOUR - HOURS}
    ips = {ip: {k: v for k, v in sv.items() if v[2] > old} for ip, sv in st["ips"].items()}
    st["ips"] = dict(sorted(((ip, sv) for ip, sv in ips.items() if sv), key=lambda x: -max(v[2] for v in x[1].values()))[:MAX_IPS])
    st["refused"] = dict(sorted(((ip, v) for ip, v in st["refused"].items() if v[2] > old), key=lambda x: -x[1][2])[:MAX_IPS])
    st["changes"] = [c for c in st["changes"] if c["t"] > now - 30 * DAY or (c["level"] == "bad" and not c["ack"])][-300:]
    out = summary(st, now, ssh_ok, tools, slow)
    if write:
        save(s, "state.json", st, 0o600)
        save(s, "perimeter.json", out, 0o640)
    return out


def acknowledge(s):
    st = load_state(s)
    n = sum(not c["ack"] for c in st["changes"])
    for c in st["changes"]:
        c["ack"] = True
    for l in st["logins"].values():
        l["mark"] = ""
    save(s, "state.json", st, 0o600)
    return n


def details(s):
    st, now = load_state(s), s.now()
    day = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t))  # noqa: E731
    out = ["Changes not marked as seen:"]
    out += [f"  {'!!' if c['level'] == 'bad' else ' !'} {day(c['t'])}  {c['text']}" + (f"  [{c['detail']}]" if c["detail"] else "") for c in st["changes"] if not c["ack"]] or ["  none"]
    out += ["", "Logins on the real SSH, last 7 days:"]
    out += [f"  {day(l['last'])}  {l['n']:>5}x  {k.split('|')[0]} from {l['ip']}  ({l['label']})" for k, l in st["logins"].items()] or ["  none"]
    out += ["", "Certificates in use:"]
    out += [f"  {(c['end'] - now) // DAY:>5} days  {c['path']}" + ("  (self-signed)" if c["self"] else "") for c in sorted(st["slow"].get("certs", []), key=lambda c: c["end"])] or ["  none found"]
    return "\n".join(out)


def main(argv, s=None):
    s = s or System()
    cmd = argv[0] if argv else ""
    if cmd == "preview":
        print(json.dumps(collect(s, write=False)))
        return
    if cmd not in ("run", "show", "ok"):
        sys.exit("usage: perimeter.py run|show|ok|preview")
    if not os.path.isdir(s.out):
        sys.exit("The perimeter monitor has not run yet: check 'systemctl status atlas-ice-perimeter.timer'.")
    lock = os.open(s.out, os.O_RDONLY)  # the timer and a terminal must not write at the same time
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if cmd == "show":
            print(details(s))
            return
        if cmd == "ok":
            n = acknowledge(s)
            print(f"Marked as seen: {plural(n, 'change')}.")
        collect(s)
    finally:
        os.close(lock)


if __name__ == "__main__":
    main(sys.argv[1:])
