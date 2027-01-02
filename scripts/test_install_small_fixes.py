"""Regression tests for installer help, none-clearing, and lure preservation (#182)."""

import os
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL = ROOT / "install.sh"
UNINSTALL = ROOT / "uninstall.sh"
CLI = ROOT / "scripts" / "atlas-ice.sh"
UPDATE = ROOT / "scripts" / "update.sh"

# the decoy questions, from the LURES default to the bait sites
DECOYS = re.search(r"^# ----- decoys$.*?(?=^LURE_BAN=)", INSTALL.read_text(), re.S | re.M).group(0)
# the nginx part: the dashboard block and the bait files on websites
NGINX = re.search(r"^# -+ Plesk dashboard$.*?(?=^# -+ Plesk firewall$)", INSTALL.read_text(), re.S | re.M).group(0)
# sed -i as GNU has it, also where the tests run on a Mac
SED_I = """sed() {
  if [ "$1" = -i ]; then shift; local f="${@: -1}"; command sed "${@:1:$#-1}" "$f" > "$f.tmp" && command mv "$f.tmp" "$f"
  else command sed "$@"; fi
}"""


def saved(src, *names):
    """The lines install.sh writes to atlas-ice.env for these settings."""
    lines = [re.search(rf"^{n}=.*$", src[src.index('cat > "$CONF"'):], re.M) for n in names]
    return "\n".join(m.group(0) for m in lines if m)


def decoys(conf, busy=(), env="", answer=None):
    """Run the decoy questions; return what the next run finds in the env file."""
    with tempfile.TemporaryDirectory() as d:
        path = pathlib.Path(d, "env")
        path.write_text(conf)
        keep = saved(INSTALL.read_text(), "LURES", "LURES_SKIPPED", "BAIT_DOMAINS", "BAIT_DOMAINS_SKIPPED")
        reply = '[ "$1" = LURES ] && printf -v "$1" "%s" "' + answer + '" || ' if answer is not None else ""
        script = f"""
CONF={path}; PLESK=1; ALL_LURES=maze,bait,es,redis; {env}
getv() {{ grep -E "^$1=" "$2" | tail -1 | cut -d= -f2- || true; }}
ask() {{ {reply}printf -v "$1" '%s' "$3"; }}
warn() {{ :; }}; ss() {{ :; }}
port_busy() {{ case " {' '.join(map(str, busy))} " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }}
{INSTALL.read_text()[INSTALL.read_text().index('clear_none()'):INSTALL.read_text().index('ask_secret()')]}
{DECOYS}
cat <<EOF
{keep}
EOF
"""
        res = subprocess.run(["bash", "-euc", script], capture_output=True, text=True)
        if res.returncode:
            raise AssertionError(res.stderr)
        return res.stdout


def value(env, name):
    return dict(line.split("=", 1) for line in env.splitlines())[name]


class InstallerSmallFixesTest(unittest.TestCase):
    def test_help_prints_all_env_var_lines(self):
        res = subprocess.run(["bash", str(INSTALL), "--help"], capture_output=True, text=True, check=True)
        for token in ("HUMAN_BAN", "ABUSEIPDB_KEY", "AI_PROVIDER", "OLLAMA_INSTALL"):
            self.assertIn(token, res.stdout)

    def test_setup_says_where_the_other_ports_are(self):
        src = INSTALL.read_text()
        intro = src[src.index("ATLAS//ICE setup."):src.index("EOF", src.index("ATLAS//ICE setup."))]
        self.assertIn("/etc/atlas-ice/atlas-ice.env", intro)
        self.assertIn("sudo atlas-ice reconfigure", intro)

    def test_clear_none_helper_clears_existing_value(self):
        src = INSTALL.read_text()
        self.assertIn("clear_none()", src)
        script = f"""
{src[src.index('clear_none()'):src.index('ask_secret()')]}
VAL=old.example.com; clear_none VAL; echo "keep=$VAL"
VAL=none; clear_none VAL; echo "lower=$VAL"
VAL=NONE; clear_none VAL; echo "upper=$VAL"
"""
        res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True)
        self.assertEqual(res.stdout.splitlines(), ["keep=old.example.com", "lower=", "upper="])

    def test_shell_scripts_have_valid_syntax(self):
        for path in (INSTALL, UNINSTALL, CLI, UPDATE):
            res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"{path}: {res.stderr}")

    def test_a_busy_port_leaves_the_decoy_out_of_this_run_only(self):
        # the decoy service reads LURES at startup and stops if one of its ports is taken
        first = decoys("LURES=maze,es,redis\n", busy=[9200])
        self.assertEqual(value(first, "LURES"), "maze,redis")
        again = decoys(first, busy=[9200])
        self.assertEqual(value(again, "LURES"), "maze,redis")
        free = decoys(again)
        self.assertEqual(sorted(value(free, "LURES").split(",")), ["es", "maze", "redis"])
        self.assertEqual(value(free, "LURES_SKIPPED"), "")

    def test_a_skipped_decoy_can_be_dropped_or_listed_again(self):
        conf = "LURES=maze\nLURES_SKIPPED=es\n"
        self.assertEqual(value(decoys(conf, answer="maze"), "LURES_SKIPPED"), "")
        self.assertEqual(value(decoys(conf, env="LURES=maze"), "LURES"), "maze")
        self.assertEqual(value(decoys("LURES=maze,es\nLURES_SKIPPED=es\n"), "LURES"), "maze,es")

    def test_the_only_decoy_skipped_does_not_bring_them_all_back(self):
        first = decoys("LURES=es\n", busy=[9200])
        self.assertEqual(value(first, "LURES"), "")
        self.assertEqual(value(decoys(first), "LURES"), "es")

    def test_no_decoys_stays_no_decoys_after_an_update(self):
        first = decoys("LURES=maze,es\n", answer="none")
        self.assertEqual(value(first, "LURES"), "")
        again = decoys(first)
        self.assertEqual(value(again, "LURES"), "")
        self.assertEqual(value(decoys(again, answer="maze,es"), "LURES"), "maze,es")

    def test_a_first_install_starts_every_decoy(self):
        self.assertEqual(value(decoys(""), "LURES"), "maze,bait,es,redis")

    def test_bait_sites_come_back_with_the_bait_decoy(self):
        first = decoys("LURES=bait,es\nBAIT_DOMAINS=a.example.com\n", busy=[8088])
        self.assertEqual(value(first, "BAIT_DOMAINS"), "")
        again = decoys(first, busy=[8088])
        self.assertEqual(value(decoys(again), "BAIT_DOMAINS"), "a.example.com")

    def nginx(self, old, new, old_bait="", bait=""):
        """Run the nginx part after the dashboard moved from old to new; return each site's file."""
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "config").mkdir()
            (root / "config/nginx-dashboard.conf").write_text("# BEGIN ATLAS-ICE\ndash __DASH_PORT__\n# END ATLAS-ICE\n")
            (root / "config/nginx-bait.conf").write_text("# BEGIN ATLAS-ICE-BAIT\nbait\n# END ATLAS-ICE-BAIT\n")
            for site in ("old.example.com", "new.example.com"):
                conf = root / "vhosts" / site / "conf"
                conf.mkdir(parents=True)
                text = "own line\n"
                if site == old:
                    text += "# BEGIN ATLAS-ICE\ndash 8090\n# END ATLAS-ICE\n"
                if site in old_bait:
                    text += "# BEGIN ATLAS-ICE-BAIT\nbait\n# END ATLAS-ICE-BAIT\n"
                (conf / "vhost_nginx.conf").write_text(text)
            part = NGINX.replace("/var/www/vhosts/system", str(root / "vhosts")).replace("/usr/local/psa/admin/sbin/httpdmng", "httpdmng")
            script = f"""
{SED_I}
SRC={root}; PLESK=1; DASH_PORT=8090; LURE_HTTP_PORT=8088
OLD_DOMAIN={old}; DASH_DOMAIN={new}; OLD_BAITD={old_bait}; D_BAITD={bait}; BAIT_DOMAINS={bait}
httpdmng() {{ echo "$2" >> {root}/reloaded; }}; nginx() {{ :; }}; warn() {{ echo "$*" >&2; }}
{part}
"""
            res = subprocess.run(["bash", "-euc", script], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.reloaded = (root / "reloaded").read_text().split() if (root / "reloaded").exists() else []
            return {s: (root / "vhosts" / s / "conf/vhost_nginx.conf").read_text() for s in ("old.example.com", "new.example.com")}

    def test_clearing_the_dashboard_domain_takes_it_off_the_website(self):
        sites = self.nginx("old.example.com", "")
        self.assertEqual(sites["old.example.com"], "own line\n")
        self.assertIn("old.example.com", self.reloaded)

    def test_moving_the_dashboard_cleans_the_previous_website(self):
        sites = self.nginx("old.example.com", "new.example.com")
        self.assertEqual(sites["old.example.com"], "own line\n")
        self.assertIn("dash 8090", sites["new.example.com"])

    def test_the_same_dashboard_domain_stays(self):
        self.assertEqual(self.nginx("old.example.com", "old.example.com")["old.example.com"].count("dash 8090"), 1)

    def test_bait_files_survive_when_only_the_dashboard_leaves(self):
        sites = self.nginx("old.example.com", "", old_bait="old.example.com", bait="old.example.com")
        self.assertNotIn("dash", sites["old.example.com"])
        self.assertEqual(sites["old.example.com"].count("# BEGIN ATLAS-ICE-BAIT"), 1)

    def test_old_sites_come_from_the_saved_settings(self):
        # DASH_DOMAIN=none in the environment must still clean the saved site
        src = INSTALL.read_text()
        self.assertIn('OLD_DOMAIN="$(getv DASH_DOMAIN "$CONF")"', src)
        self.assertIn('OLD_BAITD="$(getv BAIT_DOMAINS "$CONF")"', src)
        self.assertLess(src.index("OLD_DOMAIN="), src.index('cat > "$CONF"'))
        self.assertLess(src.index("OLD_BAITD="), src.index('cat > "$CONF"'))

    def restart(self, enabled, failing=""):
        with tempfile.TemporaryDirectory() as d:
            for name, body in (
                ("systemctl", f"""case "$1" in
  is-enabled) case " {enabled} " in *" $3 "*) exit 0 ;; *) exit 1 ;; esac ;;
  restart) echo "$2"; [ "$2" != "{failing}" ] ;;
esac"""),
                ("id", "echo 0"),
            ):
                f = pathlib.Path(d, name)
                f.write_text(f"#!/bin/bash\n{body}\n")
                f.chmod(0o755)
            env = dict(os.environ, PATH=f"{d}:{os.environ['PATH']}")
            res = subprocess.run(["bash", str(CLI), "restart"], capture_output=True, text=True, env=env)
            return res.returncode, res.stdout.split()

    def test_restart_succeeds_with_the_optional_services_off(self):
        self.assertEqual(self.restart("atlas-ice-brain atlas-ice-lures"), (0, ["atlas-ice-brain", "atlas-ice-lures"]))

    def test_restart_includes_the_optional_services_that_are_on(self):
        self.assertEqual(self.restart("atlas-ice-brain atlas-ice-galah")[1], ["atlas-ice-brain", "atlas-ice-galah"])

    def test_restart_says_when_a_service_did_not_start(self):
        code, done = self.restart("atlas-ice-brain atlas-ice-lures", failing="atlas-ice-brain")
        self.assertEqual(code, 1)
        self.assertIn("atlas-ice-lures", done)

    def test_optional_units_in_cli_and_rollback(self):
        cli_src = CLI.read_text()
        upd_src = UPDATE.read_text()
        for unit in ("atlas-ice-galah", "atlas-ice-gopot", "atlas-ice-redirect"):
            self.assertIn(unit, cli_src)
            self.assertIn(unit, upd_src)

    def test_uninstall_cleans_leftover_files(self):
        src = UNINSTALL.read_text()
        for target in (
            "/etc/systemd/system/ollama.service.d/atlas-ice.conf",
            "/run/atlas-ice-wall",
            ".atlas-ice.bak",
            ".atlas-ice-bait.bak",
        ):
            self.assertIn(target, src)


if __name__ == "__main__":
    unittest.main()
