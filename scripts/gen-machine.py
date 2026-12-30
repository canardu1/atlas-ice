#!/usr/bin/env python3
"""Regenerate the fake-machine assets from config/machine.json.

Writes:
  config/beelzebub/ssh-recon.yaml  fixed recon answers injected into the fake shell
  config/beelzebub/ssh-facts.txt   the "* facts you must keep consistent" prompt lines
  lures/machine_gen.go             the same identity as Go constants for the lures

The recon answers use {{...}} slots that the Beelzebub session-template patch
(patches/beelzebub/0002-ssh-session-templates.patch) fills per connection:
  {{ip}} {{port}} {{user}} {{tty}}         attacker's address, login user, pts
  {{ip:16}} {{user:8.8}} {{tty:8}}         the same as a column: 16 wide; 8 wide and cut at 8
  {{login_hm}} {{login_date}} {{login_long}}  session start time formats
  {{now}} {{now_hms}} {{now_nz}}           wall clock right now
  {{up_sec}} {{up_sec_xN}} {{up_dh}}       fake uptime: boot_age_seconds + running
  {{up_pretty}} {{up_since}}               uptime -p (procps wording) and uptime -s
  {{load1}} {{load5}} {{load15}}           load average
  {{m1}}..{{m4}}                           the regex capture groups
  {{sleep:N}}                              pause N seconds before answering

Run: python3 scripts/gen-machine.py  (after editing config/machine.json)
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
M = json.loads((ROOT / "config/machine.json").read_text())

NCPU = M["cpu"]["sockets"] * M["cpu"]["cores_per_socket"] * M["cpu"]["threads_per_core"]
NCORES = M["cpu"]["sockets"] * M["cpu"]["cores_per_socket"]
ARCH = M.get("arch", "x86_64")

E = []  # (regex, handler)


def H(rx, out):
    E.append((rx, out))


def J(s):
    # JSON escaping is a subset of YAML double-quoted scalars; yaml.v3 accepts it.
    return json.dumps(s)


# ---------- identity ----------

uname_a = f'Linux {M["hostname"]} {M["kernel"]["release"]} {M["kernel"]["version"]} {ARCH} {ARCH} {ARCH} GNU/Linux'
H(r"^uname(\s+2>\s*/dev/null)?\s*$", "Linux")
H(r"^uname -s(\s+2>\s*/dev/null)?\s*$", "Linux")
H(r"^uname -a(\s+2>\s*/dev/null)?\s*$", uname_a)
H(r"^uname -r(\s+2>\s*/dev/null)?\s*$", M["kernel"]["release"])
H(r"^uname -v(\s+2>\s*/dev/null)?\s*$", M["kernel"]["version"])
H(r"^(uname -m|arch|uname -p|uname -i)(\s+2>\s*/dev/null)?\s*$", ARCH)
H(r"^uname -o(\s+2>\s*/dev/null)?\s*$", "GNU/Linux")
H(r"^uname -n(\s+2>\s*/dev/null)?\s*$", M["hostname"])
H(r"^uname -m\s*\|\s*(awk\s+'\{print \$1\}'|head -n ?1)\s*$", ARCH)
H(r"^uname -[snrvmo]+$", uname_a)
H(r"^(hostname|cat /etc/hostname|cat /proc/sys/kernel/hostname|uname -n)(\s+2>\s*/dev/null)?\s*$", M["hostname"])
H(r"^(hostname -f|hostname --fqdn|dnsdomainname)(\s+2>\s*/dev/null)?\s*$", M["fqdn"])
H(r"^hostname -I(\s+2>\s*/dev/null)?\s*$", f'{M["net"]["public_ip"]} {M["net"]["lan_ip"]} ')
H(r"^cat /proc/version(\s+2>\s*/dev/null)?\s*$",
  f'Linux version {M["kernel"]["release"]} ({M["kernel"]["buildhost"]}) ({M["kernel"]["gcc"]}) {M["kernel"]["version"]}')
H(r"^cat /proc/sys/kernel/osrelease(\s+2>\s*/dev/null)?\s*$", M["kernel"]["release"])
H(r"^cat /etc/(os-release|lib/os-release)(\s+2>\s*/dev/null)?\s*$",
  f'PRETTY_NAME="{M["os"]["pretty"]}"\nNAME="Ubuntu"\nVERSION_ID="{M["os"]["version_id"]}"\n'
  f'VERSION="{M["os"]["pretty"]} (Jammy Jellyfish)"\nVERSION_CODENAME={M["os"]["codename"]}\nID={M["os"]["id"]}\n'
  f'ID_LIKE=debian\nHOME_URL="{M["os"]["home_url"]}"\nSUPPORT_URL="{M["os"]["support_url"]}"\n'
  f'BUG_REPORT_URL="{M["os"]["bug_report_url"]}"\nPRIVACY_POLICY_URL="{M["os"]["privacy_policy_url"]}"\n'
  f'UBUNTU_CODENAME={M["os"]["codename"]}')
H(r"^cat /etc/lsb-release(\s+2>\s*/dev/null)?\s*$",
  f'DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE={M["os"]["version_id"]}\nDISTRIB_CODENAME={M["os"]["codename"]}\n'
  f'DISTRIB_DESCRIPTION="{M["os"]["pretty"]}"')
H(r"^lsb_release -a(\s+2>\s*/dev/null)?\s*$",
  f'No LSB modules are available.\nDistributor ID:\tUbuntu\nDescription:\t{M["os"]["pretty"]}\n'
  f'Release:\t{M["os"]["version_id"]}\nCodename:\t{M["os"]["codename"]}')
H(r"^cat /etc/debian_version(\s+2>\s*/dev/null)?\s*$", M["os"]["debian_version"])

# ---------- cpu ----------

H(r"^(nproc|nproc --all|getconf _NPROCESSORS_ONLN|getconf _NPROCESSORS_CONF)(\s+2>\s*/dev/null)?\s*$", str(NCPU))
H(r"^cat /sys/devices/system/cpu/(online|present)(\s+2>\s*/dev/null)?\s*$", f"0-{NCPU - 1}")
H(r"^ls /sys/devices/system/cpu \| (grep -c 'cpu\[0-9\]'|grep cpu\[0-9\] \| wc -l|wc -l)(\s+2>\s*/dev/null)?\s*$", str(NCPU + 2))

lscpu = (
    f"Architecture:            {ARCH}\n"
    "  CPU op-mode(s):        32-bit, 64-bit\n"
    f'  Address sizes:         {M["cpu"]["address_sizes"]}\n'
    "  Byte Order:            Little Endian\n"
    f"CPU(s):                  {NCPU}\n"
    f"  On-line CPU(s) list:   0-{NCPU - 1}\n"
    f'Vendor ID:               {M["cpu"]["vendor_id"]}\n'
    f'  Model name:            {M["cpu"]["model_name"]}\n'
    f'    CPU family:          {M["cpu"]["family"]}\n'
    f'    Model:               {M["cpu"]["model"]}\n'
    f'    Thread(s) per core:  {M["cpu"]["threads_per_core"]}\n'
    f'    Core(s) per socket:  {M["cpu"]["cores_per_socket"]}\n'
    f'    Socket(s):           {M["cpu"]["sockets"]}\n'
    f'    Stepping:            {M["cpu"]["stepping"]}\n'
    "    CPU max MHz:         3900.0000\n"
    "    CPU min MHz:         800.0000\n"
    f'    BogoMIPS:            {M["cpu"]["bogomips"]}\n'
    f'    Flags:               {M["cpu"]["flags"]}\n'
    "Virtualization features:\n"
    "  Virtualization:        VT-x\n"
    "Caches (sum of all):\n"
    "  L1d:                   1.5 MiB (32 instances)\n"
    "  L1i:                   1 MiB (32 instances)\n"
    "  L2:                    40 MiB (32 instances)\n"
    "  L3:                    48 MiB (2 instances)\n"
    "NUMA:\n"
    f'  NUMA node(s):          {M["cpu"]["numa_nodes"]}\n'
    "  NUMA node0 CPU(s):     0-15,32-47\n"
    "  NUMA node1 CPU(s):     16-31,48-63\n"
    "Vulnerabilities:\n"
    "  Gather data sampling:  Not affected\n"
    "  Itlb multihit:         Not affected\n"
    "  L1tf:                  Not affected\n"
    "  Mds:                   Not affected\n"
    "  Meltdown:              Not affected\n"
    "  Mmio stale data:       Mitigation; Clear CPU buffers; SMT vulnerable\n"
    "  Retbleed:              Not affected\n"
    "  Spec rstack overflow:  Not affected\n"
    "  Spec store bypass:     Mitigation; Speculative Store Bypass disabled via prctl\n"
    "  Spectre v1:            Mitigation; usercopy/swapgs barriers and __user pointer sanitization\n"
    "  Spectre v2:            Mitigation; Enhanced / Automatic IBRS; IBPB conditional; RSB filling; PBRSB-eIBRS SW sequence; BHI SW loop, KVM SW loop\n"
    "  Srbds:                 Not affected\n"
    "  Tsx async abort:       Not affected")
H(r"^lscpu(\s+2>\s*/dev/null)?\s*$", lscpu)
H(r"^lscpu\s*\|\s*(head -n ?\d+|e?grep.*(model|cpu|socket|core|thread|numa|mhz|arch))\s*$",
  f"Architecture:            {ARCH}\n"
  f"CPU(s):                  {NCPU}\n"
  f"  On-line CPU(s) list:   0-{NCPU - 1}\n"
  f'  Model name:            {M["cpu"]["model_name"]}\n'
  f'    Thread(s) per core:  {M["cpu"]["threads_per_core"]}\n'
  f'    Core(s) per socket:  {M["cpu"]["cores_per_socket"]}\n'
  f'    Socket(s):           {M["cpu"]["sockets"]}\n'
  f'  NUMA node(s):          {M["cpu"]["numa_nodes"]}')


def cpuinfo():
    c = M["cpu"]
    blocks = []
    for i in range(NCPU):
        sock, core = (i % (NCPU // 2)) // c["cores_per_socket"], i % c["cores_per_socket"]
        apicid = (i % (NCPU // 2)) * 2 + (i // (NCPU // 2))
        blocks.append(
            f"processor\t: {i}\nvendor_id\t: {c['vendor_id']}\ncpu family\t: {c['family']}\nmodel\t\t: {c['model']}\n"
            f"model name\t: {c['model_name']}\nstepping\t: {c['stepping']}\nmicrocode\t: {c['microcode']}\n"
            f"cpu MHz\t\t: {c['mhz']}\ncache size\t: {c['cache_kb']} KB\nphysical id\t: {sock}\nsiblings\t: {NCORES * 2}\n"
            f"core id\t\t: {core}\ncpu cores\t: {c['cores_per_socket']}\napicid\t\t: {apicid}\ninitial apicid\t: {apicid}\n"
            "fpu\t\t: yes\nfpu_exception\t: yes\n"
            f"cpuid level\t: {c['cpuid_level']}\nwp\t\t: yes\nflags\t\t: {c['flags']}\nbugs\t\t: {c['bugs']}\n"
            f"bogomips\t: {c['bogomips']}\nclflush size\t: 64\ncache_alignment\t: 64\n"
            f"address sizes\t: {c['address_sizes']}\npower management:")
    return "\n\n".join(blocks) + "\n"


H(r"^cat /proc/cpuinfo(\s+2>\s*/dev/null)?\s*$", cpuinfo())
H(r"^cat /proc/cpuinfo\s*\|\s*(grep -c\s+'?processor|grep\s+'?processor'? \| wc -l)\s*$", str(NCPU))
H(r"^cat /proc/cpuinfo\s*\|\s*wc -l\s*$", str(NCPU * 32))
H(r"^cat /proc/cpuinfo\s*\|\s*(head -n ?\d+|e?grep\s+-i?\s*'?(model name|physical id|core id)'?)\s*$",
  "\n".join(f"model name\t: {M['cpu']['model_name']}" for _ in range(NCPU)))
H(r"^(grep -c processor /proc/cpuinfo|grep processor /proc/cpuinfo \| wc -l)(\s+2>\s*/dev/null)?\s*$", str(NCPU))

# ---------- memory ----------

mem = M["memory"]
mi = mem["total_kb"], mem["free_kb"], mem["avail_kb"], mem["buffers_kb"], mem["cached_kb"], mem["swap_kb"]
H(r"^cat /proc/meminfo(\s+2>\s*/dev/null)?\s*$",
  f"MemTotal:       {mi[0]} kB\nMemFree:        {mi[1]} kB\nMemAvailable:   {mi[2]} kB\n"
  f"Buffers:         {mi[3]} kB\nCached:         {mi[4]} kB\nSwapCached:            0 kB\n"
  "Active:         41200640 kB\nInactive:       28901376 kB\nActive(anon):   27684352 kB\n"
  "Inactive(anon):  4124672 kB\nActive(file):   13516288 kB\nInactive(file): 24776704 kB\n"
  "Unevictable:       27648 kB\nMlocked:           27648 kB\n"
  f"SwapTotal:       {mi[5]} kB\nSwapFree:        {mem['swap_free_kb']} kB\n"
  "Dirty:              1024 kB\nWriteback:             0 kB\nAnonPages:      31122432 kB\n"
  "Mapped:           788480 kB\nShmem:            412672 kB\nKReclaimable:    3112192 kB\n"
  "Slab:            4124672 kB\nSReclaimable:    3112192 kB\nSUnreclaim:      1012480 kB\n"
  "KernelStack:       24576 kB\nPageTables:        98304 kB\nCommitLimit:    140406784 kB\n"
  "Committed_AS:   41246720 kB\nVmallocTotal:   34359738367 kB\nVmallocUsed:      131072 kB\n"
  "VmallocChunk:          0 kB\nPercpu:           110592 kB\nHardwareCorrupted:     0 kB\n"
  "AnonHugePages:         0 kB\nShmemHugePages:        0 kB\nShmemPmdMapped:        0 kB\n"
  "FileHugePages:         0 kB\nFilePmdMapped:         0 kB\nHugePages_Total:       0\n"
  "HugePages_Free:        0\nHugePages_Rsvd:        0\nHugePages_Surp:        0\n"
  "Hugepagesize:       2048 kB\nHugetlb:               0 kB\nDirectMap4k:     1048576 kB\n"
  "DirectMap2M:    33030144 kB\nDirectMap1G:    234881024 kB")
mb = mi[0] // 1024
H(r"^free -m(\s+2>\s*/dev/null)?\s*$",
  "               total        used        free      shared  buff/cache   available\n"
  f"Mem:          {mb}       57344      {mi[1] // 1024}         402       {(mi[3] + mi[4]) // 1024}      {mi[2] // 1024}\n"
  f"Swap:          {mi[5] // 1024}           0        {mi[5] // 1024}")
H(r"^free -h(\s+2>\s*/dev/null)?\s*$",
  "               total        used        free      shared  buff/cache   available\n"
  f"Mem:           252Gi        56Gi       189Gi       402Mi        30Gi       237Gi\n"
  "Swap:          8.0Gi          0B       8.0Gi")
H(r"^free -g(\s+2>\s*/dev/null)?\s*$",
  "               total        used        free      shared  buff/cache   available\n"
  f"Mem:           {mi[0] // 1048576}          {58720256 // 1048576}        {mi[1] // 1048576}           0          {(mi[3] + mi[4]) // 1048576}         {mi[2] // 1048576}\n"
  f"Swap:            {mi[5] // 1048576}           0           {mi[5] // 1048576}")
H(r"^free(\s+-k)?(\s+2>\s*/dev/null)?\s*$",
  "               total        used        free      shared  buff/cache   available\n"
  f"Mem:       {mi[0]}    58720256   {mi[1]}      412672    {mi[3] + mi[4]}   {mi[2]}\n"
  f"Swap:       {mi[5]}           0     {mi[5]}")
H(r"^vm_stat|^vmstat(\s+-s)?(\s+2>\s*/dev/null)?\s*$",
  f"  {mi[0]}  K total memory\n  58814464  K used memory\n  31514624  K active memory\n  29491200  K inactive memory\n"
  f"  {mi[1]}  K free memory\n   {mi[3]}  K buffer memory\n  {mi[4]}  K swap cache\n  {mi[5]}  K total swap\n        0  K used swap\n  {mi[5]}  K free swap\n"
  "   4120024 non-nice user cpu ticks\n     41203 nice user cpu ticks\n    812421 system cpu ticks\n 258241221 idle cpu ticks\n"
  "    104124 IO-wait cpu ticks\n         0 IRQ cpu ticks\n     58214 softirq cpu ticks\n         0 stolen cpu ticks\n"
  "  84124211 pages paged in\n  41284122 pages paged out\n         0 pages swapped in\n         0 pages swapped out\n"
  "  21401242 interrupts\n 128412241 CPU context switches\n1750124812 boot time\n   4128401 forks")

# ---------- chassis / DMI ----------

dmi = M["dmi"]
for f, v in [("sys_vendor", dmi["sys_vendor"]), ("product_name", dmi["product_name"]),
             ("product_version", dmi["product_version"]), ("product_serial", dmi["product_serial"]),
             ("board_vendor", dmi["board_vendor"]), ("board_name", dmi["board_name"]),
             ("board_version", dmi["board_version"]), ("board_serial", dmi["board_serial"]),
             ("bios_vendor", dmi["bios_vendor"]), ("bios_version", dmi["bios_version"]),
             ("bios_date", dmi["bios_date"]), ("chassis_type", dmi["chassis_type"]),
             ("chassis_serial", dmi["chassis_serial"])]:
    H(rf"^cat /sys/class/dmi/id/{f}(\s+2>\s*/dev/null)?\s*$", v)
H(r"^(cat /sys/class/dmi/id/\*|for f in /sys/class/dmi/id/\*)(\s+2>\s*/dev/null)?\s*$",
  f'{dmi["sys_vendor"]}\n{dmi["product_name"]}\n{dmi["bios_version"]}')
H(r"^dmidecode(\s+2>\s*/dev/null)?\s*$",
  f"# dmidecode 3.3\nGetting SMBIOS data from sysfs.\nSMBIOS 3.5.0 present.\n\nHandle 0x0100, DMI type 1, 27 bytes\nSystem Information\n"
  f'\tManufacturer: {dmi["sys_vendor"]}\n\tProduct Name: {dmi["product_name"]}\n\tVersion: {dmi["product_version"]}\n'
  f'\tSerial Number: {dmi["product_serial"]}\n\tUUID: a4f8c210-9b3d-4e1a-b217-7c0a4d52f818\n'
  "\tWake-up Type: Power Switch\n\tSKU Number: Default string\n\tFamily: Default string")

# ---------- processes ----------

KT = ["cpuhp/{}", "migration/{}", "ksoftirqd/{}", "idle_inject/{}", "kworker/{}:0H"]


# When ps says a process began: with the machine, or with this login. The shell
# fills them in, so they agree with uptime and w.
BOOTED, JUST_NOW = "{{boot_md}}", "{{login_hm}}"


def ps_rows():
    """(user, pid, cpu, mem, vsz, rss, tty, stat, start, time, command)"""
    rows = [("root", 1, "0.0", "0.0", 169456, 13240, "?", "Ss", BOOTED, "0:12", "/sbin/init"),
            ("root", 2, "0.0", "0.0", 0, 0, "?", "S", BOOTED, "0:00", "[kthreadd]"),
            ("root", 3, "0.0", "0.0", 0, 0, "?", "I<", BOOTED, "0:00", "[rcu_gp]"),
            ("root", 4, "0.0", "0.0", 0, 0, "?", "I<", BOOTED, "0:00", "[rcu_par_gp]"),
            ("root", 5, "0.0", "0.0", 0, 0, "?", "I<", BOOTED, "0:00", "[netns]"),
            ("root", 6, "0.0", "0.0", 0, 0, "?", "I<", BOOTED, "0:00", "[mm_percpu_wq]")]
    pid = 10
    for i in range(NCPU):
        for t in KT:
            rows.append(("root", pid, "0.0", "0.0", 0, 0, "?", "I<" if t.startswith(("cpuhp", "idle", "kworker")) else "S",
                         BOOTED, "0:00", f"[{t.format(i)}]"))
            pid += 1
    for i in range(8):
        rows.append(("root", pid, "0.0", "0.0", 0, 0, "?", "I", BOOTED, "0:01", f"[kworker/{i}:1-events]"))
        pid += 1
    rows += [
        ("root", 412, "0.0", "0.0", 96820, 21440, "?", "Ss", BOOTED, "2:14", "/lib/systemd/systemd-journald"),
        ("root", 438, "0.0", "0.0", 28740, 5120, "?", "Ss", BOOTED, "0:31", "/lib/systemd/systemd-udevd"),
        ("systemd+", 449, "0.0", "0.0", 21980, 6100, "?", "Ss", BOOTED, "0:58", "/lib/systemd/systemd-timesyncd"),
        ("root", 502, "0.0", "0.0", 41240, 3100, "?", "Ss", BOOTED, "1:02", "/usr/sbin/smartd -n"),
        ("root", 511, "0.0", "0.0", 90100, 4200, "?", "SLsl", BOOTED, "0:44", "/sbin/multipathd -d -s"),
        ("root", 544, "0.0", "0.0", 18200, 2800, "?", "Ss", BOOTED, "0:20", "/usr/sbin/irqbalance --foreground"),
        ("root", 551, "0.0", "0.0", 22100, 5300, "?", "Ss", BOOTED, "0:41", "/lib/systemd/systemd-logind"),
        ("root", 553, "0.0", "0.0", 11900, 2900, "?", "Ss", BOOTED, "1:20", "/usr/bin/dbus-daemon --system"),
        ("syslog", 556, "0.0", "0.0", 222500, 8100, "?", "Ssl", BOOTED, "1:38", "/usr/sbin/rsyslogd -n -iNONE"),
        ("root", 561, "0.0", "0.0", 18104, 3420, "?", "Ss", BOOTED, "0:18", "/usr/sbin/cron -f"),
        ("root", 588, "0.0", "0.0", 72344, 6612, "?", "Ss", BOOTED, "0:04", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"),
        ("root", 590, "0.0", "0.0", 14200, 2200, "tty1", "Ss+", BOOTED, "0:00", "/sbin/agetty -o -p -- \\u --noclear tty1 linux"),
        ("root", 596, "0.0", "0.0", 28320, 4400, "?", "Ss", BOOTED, "0:12", "/usr/sbin/NetworkManager --no-daemon"),
        ("root", 601, "0.0", "0.0", 2210312, 42988, "?", "Ssl", BOOTED, "7:12", "/usr/bin/containerd"),
        ("root", 655, "0.3", "0.1", 4023124, 96120, "?", "Ssl", BOOTED, "48:40", "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock"),
        ("root", 890, "0.0", "0.0", 112400, 8400, "?", "Ss", BOOTED, "0:02", "/usr/lib/polkit-1/polkitd --no-debug"),
        ("root", 902, "0.0", "0.0", 331400, 12100, "?", "Ssl", BOOTED, "1:11", "/usr/lib/udisks2/udisksd"),
        ("root", 1502, "0.0", "0.0", 88220, 11840, "?", "Sl", BOOTED, "0:11", "nvidia-persistenced --persistence-mode"),
        ("postgres", 1034, "0.0", "0.1", 224116, 221844, "?", "Ss", BOOTED, "0:44", "/usr/lib/postgresql/15/bin/postgres -D /var/lib/postgresql/15/main"),
        ("postgres", 1088, "0.0", "0.0", 224116, 5120, "?", "Ss", BOOTED, "0:38", "postgres: checkpointer"),
        ("postgres", 1089, "0.0", "0.0", 224116, 8840, "?", "Ss", BOOTED, "0:22", "postgres: background writer"),
        ("postgres", 1090, "0.0", "0.0", 224116, 6200, "?", "Ss", BOOTED, "0:14", "postgres: walwriter"),
        ("postgres", 1091, "0.0", "0.0", 224680, 4300, "?", "Ss", BOOTED, "0:08", "postgres: autovacuum launcher"),
        ("postgres", 1092, "0.0", "0.0", 224116, 3800, "?", "Ss", BOOTED, "0:06", "postgres: stats collector"),
        ("postgres", 1093, "0.0", "0.0", 224568, 4100, "?", "Ss", BOOTED, "0:02", "postgres: logical replication launcher"),
        ("root", 1201, "0.4", "0.3", 1888300, 812300, "?", "Ssl", BOOTED, "19:02", "/usr/bin/qdrant"),
        ("root", 1310, "0.1", "0.4", 3304800, 1188410, "?", "Ssl", BOOTED, "312:44", "/usr/local/bin/bitcoind -daemon"),
        ("root", 1392, "0.0", "0.0", 12240, 3120, "?", "Ss", BOOTED, "0:09", "smsd: MAINPROCESS"),
        ("root", 1393, "0.0", "0.0", 12372, 2284, "?", "S", BOOTED, "1:26", "smsd: GSM1"),
        ("root", 1440, "0.0", "0.0", 44716, 5210, "?", "Ss", BOOTED, "0:00", "nginx: master process /usr/sbin/nginx -g daemon off;"),
        ("www-data", 1441, "0.0", "0.0", 45120, 6100, "?", "S", BOOTED, "0:14", "nginx: worker process"),
        ("www-data", 1442, "0.0", "0.0", 45120, 6088, "?", "S", BOOTED, "0:12", "nginx: worker process"),
        ("www-data", 1443, "0.0", "0.0", 45120, 6020, "?", "S", BOOTED, "0:13", "nginx: worker process"),
        ("www-data", 1444, "0.0", "0.0", 45120, 5984, "?", "S", BOOTED, "0:11", "nginx: worker process"),
        ("ollama", 2088, "0.6", "1.4", 7102112, 3702984, "?", "Ssl", BOOTED, "242:17", "/usr/local/bin/ollama serve"),
        ("root", 2201, "0.0", "0.0", 88120, 6100, "?", "Ssl", BOOTED, "2:41", "/usr/bin/node_exporter"),
        ("root", 2380, "0.0", "0.0", 88420, 4400, "?", "Ss", BOOTED, "0:00", "/usr/sbin/atd -f"),
        # its password is swapped for the visitor's own (thread.go in the shell)
        ("backup", 2643, "0.0", "0.0", 9876, 3412, "?", "Ss", BOOTED, "0:21", "/bin/bash /var/backups/offsite-sync.sh --user backup --pass N1ghtlySync!n45 --dest nas-01:/backup/offsite"),
        ("root", 3010, "0.0", "0.0", 220400, 9800, "?", "Ssl", BOOTED, "4:31", "python3 /usr/bin/unattended-upgrade-shutdown --wait-for-signal"),
        ("root", 3355, "0.0", "0.0", 21412, 4372, "?", "Ss", "Dec13", "0:00", "sshd: admin [priv]"),
        ("admin", 3411, "0.0", "0.0", 22640, 5512, "?", "S", "Dec13", "0:00", "sshd: admin@pts/0"),
        ("admin", 3412, "0.0", "0.0", 10212, 4988, "pts/0", "Ss", "Dec13", "0:00", "-bash"),
        ("admin", 3427, "0.0", "0.0", 17764, 7204, "pts/0", "S+", "Dec13", "0:00", "ssh backup@10.20.0.12"),
        ("root", 4102, "0.0", "0.0", 21412, 4300, "?", "Ss", "08:14", "0:00", "sshd: root [priv]"),
        ("root", 4210, "0.0", "0.0", 21420, 4410, "?", "Ss", JUST_NOW, "0:00", "sshd: [net]"),
        ("root", 4211, "0.0", "0.0", 22680, 5520, "?", "R", JUST_NOW, "0:00", "sshd: root@{{tty}}"),
        ("root", 4212, "0.0", "0.0", 10300, 5100, "{{tty}}", "Ss", JUST_NOW, "0:00", "-bash"),
    ]
    return rows


def tty_col(tty):
    """ps pads the terminal to eight columns; the slot comes out as pts/0."""
    return tty + " " * (8 - (5 if tty == "{{tty}}" else len(tty)))


def clock(tm):
    """The CPU time as ps -e and ps -ef write it: 312:44 is 05:12:44."""
    m, s = tm.split(":")
    return f"{int(m) // 60:02d}:{int(m) % 60:02d}:{s}"


def comm_of(r):
    """The bare name ps -e shows, and /proc/<pid>/comm with it."""
    pid, cmd = r[1], r[10]
    if pid == 1:
        return "systemd"
    if cmd.startswith("["):
        return cmd.strip("[]")[:15]
    return cmd.split(" ")[0].rstrip(":").split("/")[-1].lstrip("-")[:15]


def ppid_of(r):
    """The parent ps -ef shows, and /proc with it."""
    pid, cmd = r[1], r[10]
    if pid <= 2:
        return 0
    if cmd.startswith("["):
        return 2
    kids = {3411: 3355, 3412: 3411, 3427: 3412, 4211: 4102, 4212: 4211, 4213: 4212, 1393: 1392}
    if pid in kids:
        return kids[pid]
    if cmd.startswith("nginx: worker"):
        return 1440
    if cmd.startswith("postgres: "):
        return 1034
    if cmd.startswith("sshd: ") and "[listener]" not in cmd:
        return 588
    return 1


def fmt_aux(r, tree_prefix=""):
    u, pid, cpu, mem, vsz, rss, tty, stat, start, tm, cmd = r
    return (f"{u:<8} {pid:>7} {cpu:>4} {mem:>4} {vsz:>6} {rss:>5} {tty_col(tty)} {stat:<4} {start} "
            f"{tm:>6} {tree_prefix}{cmd}")


def fmt_ef(r):
    u, pid, cpu, mem, vsz, rss, tty, stat, start, tm, cmd = r
    ppid = ppid_of(r)
    return f"{u:<8} {pid:>7} {ppid:>7}  0 {start} {tty_col(tty)} {clock(tm)} {cmd}"


rows = ps_rows()
PS = ("root", 4213, "0.0", "0.0", 10656, 3400, "{{tty}}", "R+", JUST_NOW, "0:00")  # ps itself
# {{procs}}/{{procs_e}}/{{procs_ef}}/{{procs_top}} are the attacker's own
# launched payloads, rendered by the fake-fs patch so ps shows what it ran.
H(r"^ps auxw{0,2}(\s+2>\s*/dev/null)?\s*$",
  "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
  + "\n".join(fmt_aux(r) for r in rows) + "\n" + fmt_aux(PS + ("ps aux",)) + "\n{{procs}}")
H(r"^ps -ef(\s+2>\s*/dev/null)?\s*$",
  "UID          PID    PPID  C STIME TTY          TIME CMD\n"
  + "\n".join(fmt_ef(r) for r in rows) + "\n" + fmt_ef(PS + ("ps -ef",)) + "\n{{procs_ef}}")
H(r"^(ps -x|ps x|ps -x -ww)(\s+2>\s*/dev/null)?\s*$",
  "    PID TTY      STAT   TIME COMMAND\n"
  + "\n".join(f"{pid:>7} {tty_col(tty)} {stat:<4} {tm:>6} {cmd}" for _, pid, _, _, _, _, tty, stat, _, tm, cmd in rows)
  + "\n   4213 {{tty}}    R+     0:00 ps -x\n{{procs_e}}")
H(r"^ps auxf(\s+2>\s*/dev/null)?\s*$",
  "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
  + "\n".join(fmt_aux(r) for r in rows) + "\n" + fmt_aux(PS + ("ps auxf",)) + "\n{{procs}}")
H(r"^ps auxf?\s*\|\s*e?grep\s+-v?\s+'?(root|\[)'?\s*$",
  "\n".join(fmt_aux(r) for r in rows if r[0] != "root" and not r[10].startswith("[")))
H(r"^(ps -e|ps -A|ps --all|ps -el)(\s+2>\s*/dev/null)?\s*$",
  "    PID TTY          TIME CMD\n"
  + "\n".join(f"{r[1]:>7} {tty_col(r[6])} {clock(r[9])} {comm_of(r)}" for r in rows)
  + "\n   4213 {{tty}}    00:00:00 ps\n{{procs_e}}")
H(r"^ps(-f)?(\s+2>\s*/dev/null)?\s*$",
  "    PID TTY      STAT   TIME COMMAND\n"
  "   4212 {{tty}}    Ss     0:00 -bash\n"
  "   4213 {{tty}}    R+     0:00 ps")
H(r"^ps auxf?\s*\|\s*(head -n ?\d+|grep -v? .*)$",
  "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
  + "\n".join(fmt_aux(r) for r in rows[:12]))
H(r"^top -[bn]+ ?1?(\s+-n ?1)?(\s+2>\s*/dev/null)?\s*$",
  "top - {{now_hms}} up {{up_dh}},  2 users,  load average: {{load1}}, {{load5}}, {{load15}}\n"
  f"Tasks: {len(rows) + 1} total,   1 running, {len(rows)} sleeping,   0 stopped,   0 zombie\n"
  "%Cpu(s):  2.9 us,  0.8 sy,  0.0 ni, 96.0 id,  0.2 wa,  0.0 hi,  0.1 si,  0.0 st\n"
  f"MiB Mem : {mb}.0 total, {mi[1] // 1024}.0 free,  57344.0 used,  {(mi[3] + mi[4]) // 1024}.0 buff/cache\n"
  "MiB Swap:  8192.0 total,   8192.0 free,      0.0 used. 237568.0 avail Mem\n\n"
  "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n"
  "   2088 ollama    20   0 7102112 3702984  44128 S   6.2   1.4 242:17.31 ollama\n"
  "   1201 root      20   0 1888300 812300  15440 S   1.9   0.3  19:02.55 qdrant\n"
  "    655 root      20   0 4023124  96120  31204 S   0.9   0.0  48:40.02 dockerd\n"
  "   1034 postgres  20   0  224116 221844 205112 S   0.4   0.1   0:44.12 postgres\n"
  "    601 root      20   0 2210312  42988  18220 S   0.3   0.0   7:12.44 containerd\n"
  "   1440 root      20   0   44716   5210   2210 S   0.0   0.0   0:00.10 nginx\n"
  "   1502 root      20   0   88220  11840   5210 S   0.0   0.0   0:11.02 nvidia-persistenced\n"
  "      1 root      20   0  169456  13240   8100 S   0.0   0.0   0:12.44 systemd\n"
  "    412 root      20   0   96820  21440  11220 S   0.0   0.0   2:14.02 systemd-journal\n"
  "    588 root      20   0   72344   6612   4100 S   0.0   0.0   0:04.18 sshd\n"
  "{{procs_top}}")
H(r"^top -b -n ?1\s*\|\s*(head -n ?\d+)\s*$",
  "top - {{now_hms}} up {{up_dh}},  2 users,  load average: {{load1}}, {{load5}}, {{load15}}\n"
  f"Tasks: {len(rows) + 1} total,   1 running, {len(rows)} sleeping,   0 stopped,   0 zombie\n"
  "%Cpu(s):  2.9 us,  0.8 sy,  0.0 ni, 96.0 id,  0.2 wa,  0.0 hi,  0.1 si,  0.0 st\n"
  f"MiB Mem : {mb}.0 total, {mi[1] // 1024}.0 free,  57344.0 used,  {(mi[3] + mi[4]) // 1024}.0 buff/cache\n"
  "MiB Swap:  8192.0 total,   8192.0 free,      0.0 used. 237568.0 avail Mem")

# ---------- uptime / who is connected ----------

H(r"^cat /proc/uptime(\s+2>\s*/dev/null)?\s*$", "{{up_sec}} {{up_sec_x" + str(NCPU - 2) + "}}")
H(r"^cat /proc/loadavg(\s+2>\s*/dev/null)?\s*$", "{{load1}} {{load5}} {{load15}} 2/418 8412")
H(r"^uptime\s+(-p|--pretty)(\s+2>\s*/dev/null)?\s*$", "{{up_pretty}}")
H(r"^uptime\s+(-s|--since)(\s+2>\s*/dev/null)?\s*$", "{{up_since}}")
H(r"^uptime(\s*\|\s*grep -o? ?'?(up [^,']+)'?)?(\s+2>\s*/dev/null)?\s*$",
  " {{now_hms}} up {{up_dh}},  2 users,  load average: {{load1}}, {{load5}}, {{load15}}")
H(r"^w(\s+2>\s*/dev/null)?\s*$",
  " {{now_hms}} up {{up_dh}},  2 users,  load average: {{load1}}, {{load5}}, {{load15}}\n"
  "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
  "admin    pts/0    10.20.6.41       Dec13    2days  0.03s  0.01s ssh backup@10.20.0.12\n"
  "{{user:8.8}} {{tty:8}} {{ip:16.16}} {{login_hm}}    0.00s  0.02s  0.00s w")
H(r"^who(\s+2>\s*/dev/null)?\s*$",
  "admin    pts/0        2026-12-13 22:51 (10.20.6.41)\n"
  "{{user:8}} {{tty:12}} {{login_date}} {{login_hm}} ({{ip}})")
H(r"^who -[au]+(\s+2>\s*/dev/null)?\s*$",
  "           system boot  2026-10-29 06:41\n"
  "admin    + pts/0        2026-12-13 22:51   2days      3411 (10.20.6.41)\n"
  "{{user:8}} + {{tty:12}} {{login_date}} {{login_hm}}   00:00        4211 ({{ip}})")
H(r"^users(\s+2>\s*/dev/null)?\s*$", "admin {{user}}")
H(r"^who am i(\s+2>\s*/dev/null)?\s*$", "{{user:8}} {{tty:12}} {{login_date}} {{login_hm}} ({{ip}})")
H(r"^whoami(\s+2>\s*/dev/null)?\s*$", "{{user}}")
H(r"^logname(\s+2>\s*/dev/null)?\s*$", "{{user}}")
H(r"^id(\s+2>\s*/dev/null)?\s*$", "uid=0(root) gid=0(root) groups=0(root)")
H(r"^groups(\s+2>\s*/dev/null)?\s*$", "root")
H(r"^tty(\s+2>\s*/dev/null)?\s*$", "/dev/{{tty}}")
H(r"^pwd(\s+2>\s*/dev/null)?\s*$", M["home"])
H(r"^date(\s+2>\s*/dev/null)?\s*$", "{{now}}")
H(r"^cat /proc/self/cgroup(\s+2>\s*/dev/null)?\s*$", M["kernel"]["cgroup"])

lastlog = ("Username         Port     From             Latest\n"
           + "".join(f'{l["user"]:<17}{l["tty"]:<8}{l["from"]:<18}{l["day"]} {l["date"]} {l["time"]}:00 +0000 2026\n'
                     for l in M["logins"])
           + "accounting       pts/3                     **Never logged in**\n"
             "postgres                                **Never logged in**\n"
             "ollama                                  **Never logged in**")
H(r"^lastlog(\s+2>\s*/dev/null)?\s*$", lastlog.rstrip())
def _hm(t):
    h, m = t.split(":")
    return int(h) * 60 + int(m)


last = "{{user:8.8}} {{tty:12}} {{ip:16}} {{login_w}}   still logged in\n"
for l in reversed(M["logins"]):
    dur = _hm(l["until"]) - _hm(l["time"])
    last += f'{l["user"]:<9}{l["tty"]:<13}{l["from"]:<17}{l["day"]} {l["date"]} {l["time"]} - {l["until"]}  ({dur // 60:02d}:{dur % 60:02d})\n'
last += "\nwtmp begins Mon Nov  2 04:11:08 2026"
H(r"^last(\s+-\d+)?(\s+2>\s*/dev/null)?\s*$", last)
H(r"^last \| head(\s+-n ?\d+)?\s*$", last.split("\n\n")[0])

env_block = (
    "SHELL=/bin/bash\n"
    "SSH_CLIENT={{ip}} {{port}} 22\n"
    f'SSH_CONNECTION={{ip}} {{port}} {M["net"]["public_ip"]} 22\n'
    "SSH_TTY=/dev/{{tty}}\n"
    "USER={{user}}\nLOGNAME={{user}}\nHOME=/root\n"
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin\n"
    "TERM=xterm\nLANG=en_US.UTF-8\nPWD=/root\nOLDPWD=/root\nSHLVL=1\n_=/usr/bin/env")
H(r"^(env|printenv)(\s+2>\s*/dev/null)?\s*$", env_block)
H(r"^env\s*\|\s*e?grep\s+(-i\s+)?'?(path|home|user|shell|ssh|term|lang|pwd|hostname)'?\s*$",
  "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin\n"
  "HOME=/root\nUSER={{user}}\nSHELL=/bin/bash\nSSH_CLIENT={{ip}} {{port}} 22\nSSH_TTY=/dev/{{tty}}\nTERM=xterm\nPWD=/root")
H(r"^env\s*\|\s*e?grep\s+(-i\s+)?'?(proxy|http_proxy|https_proxy)'?\s*$", "")
H(r"^(export|set)(\s+2>\s*/dev/null)?\s*$",
  "\n".join("declare -x " + l for l in env_block.split("\n")))
H(r"^cat /proc/self/environ(\s+2>\s*/dev/null)?\s*$", env_block.replace("\n", "\x00"))
H(r"^echo \$SSH_CLIENT(\s+2>\s*/dev/null)?\s*$", "{{ip}} {{port}} 22")
H(r"^echo \$SSH_CONNECTION(\s+2>\s*/dev/null)?\s*$", f'{{{{ip}}}} {{{{port}}}} {M["net"]["public_ip"]} 22')
H(r"^echo \$SSH_TTY(\s+2>\s*/dev/null)?\s*$", "/dev/{{tty}}")
H(r"^echo \$(HOME|PWD)(\s+2>\s*/dev/null)?\s*$", M["home"])
H(r"^echo \$(USER|LOGNAME)(\s+2>\s*/dev/null)?\s*$", "{{user}}")
H(r"^echo \$(SHELL)(\s+2>\s*/dev/null)?\s*$", "/bin/bash")
H(r"^echo \$PATH(\s+2>\s*/dev/null)?\s*$",
  "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin")
H(r"^echo \$TERM(\s+2>\s*/dev/null)?\s*$", "xterm")
H(r"^echo \$(HOSTNAME|HOST)(\s+2>\s*/dev/null)?\s*$", M["hostname"])
H(r"^echo \$0(\s+2>\s*/dev/null)?\s*$", "-bash")
H(r"^echo \$\$(\s+2>\s*/dev/null)?\s*$", "4212")
H(r"^echo \$\?(\s+2>\s*/dev/null)?\s*$", "0")
H(r"^echo \$(UID|EUID)(\s+2>\s*/dev/null)?\s*$", "0")
H(r"^echo \$LANG(\s+2>\s*/dev/null)?\s*$", "en_US.UTF-8")
H(r"^echo \$(DISPLAY|SSH_AUTH_SOCK)(\s+2>\s*/dev/null)?\s*$", "")
H(r"^echo \$(HOSTTYPE|MACHTYPE)(\s+2>\s*/dev/null)?\s*$", ARCH)
H(r"^echo \$OSTYPE(\s+2>\s*/dev/null)?\s*$", "linux-gnu")
H(r"^echo -?[neE]{0,2} ?[\"']?([^$\"']*)[\"']?$", "{{m1}}")

# ---------- storage ----------

H(r"^df -hT?(\s+2>\s*/dev/null)?\s*$",
  "Filesystem      Size  Used Avail Use% Mounted on\n"
  "tmpfs            25G  1.5M   25G   1% /run\n"
  "/dev/md0        3.6T  1.1T  2.4T  32% /\n"
  "tmpfs           126G     0  126G   0% /dev/shm\n"
  "tmpfs           5.0M  8.0K  5.0M   1% /run/lock\n"
  "efivarfs        128K  4.0K  124K   4% /sys/firmware/efi/efivars\n"
  "/dev/nvme0n1p1  511M  6.2M  505M   2% /boot/efi\n"
  "/dev/md1        7.3T  4.8T  2.2T  69% /srv\n"
  "tmpfs            25G   16K   25G   1% /run/user/0")
H(r"^(df|df -k)(\s+2>\s*/dev/null)?\s*$",
  "Filesystem     1K-blocks      Used Available Use% Mounted on\n"
  "tmpfs           26424115     1536  26422579   1% /run\n"
  "/dev/md0      3774820148 1153433102 2441120048  32% /\n"
  "tmpfs          132120576        0 132120576   0% /dev/shm\n"
  "tmpfs               5120        8      5112   1% /run/lock\n"
  "/dev/nvme0n1p1    523260    6348    516912   2% /boot/efi\n"
  "/dev/md1      7746084564 5028614122 2528644882  69% /srv\n"
  "tmpfs           26424115       16  26424099   1% /run/user/0")

# ---------- GPU ----------

g0, g1 = M["gpus"][0], M["gpus"][1]
H(r"^nvidia-smi(\s+2>\s*/dev/null)?\s*$",
  "+---------------------------------------------------------------------------------------+\n"
  f"| NVIDIA-SMI {M['nvidia_driver']:<12}             Driver Version: {M['nvidia_driver']}   CUDA Version: {M['cuda']}    |\n"
  "+-----------------------------------------+----------------------+----------------------+\n"
  "| GPU  Name                 Persistence-M| Bus-Id        Disp.A | Volatile Uncorr. ECC |\n"
  "| Fan  Temp   Perf          Pwr:Usage/Cap|         Memory-Usage | GPU-Util  Compute M. |\n"
  "|                                         |                      |               MIG M. |\n"
  "+=========================================+======================+======================+\n"
  f"|   0  NVIDIA A100 80GB PCIe          On  | 00000000:81:00.0 Off |                    0 |\n"
  f"| N/A   {g0['temp_c']}C    P0              {float(g0['power_w']):.0f}W / 300W|      0MiB / 81920MiB |      0%      Default |\n"
  "|                                         |                      |             Disabled |\n"
  "+-----------------------------------------+----------------------+----------------------+\n"
  f"|   1  NVIDIA A100 80GB PCIe          On  | 00000000:C1:00.0 Off |                    0 |\n"
  f"| N/A   {g1['temp_c']}C    P0              {float(g1['power_w']):.0f}W / 300W|      0MiB / 81920MiB |      0%      Default |\n"
  "|                                         |                      |             Disabled |\n"
  "+-----------------------------------------+----------------------+----------------------+\n"
  "|                                                                                       |\n"
  "+-----------------------------------------+----------------------+----------------------+\n"
  "| Processes:                                                                              |\n"
  "|  GPU   GI   CI        PID   Type   Process name                          GPU Memory   |\n"
  "|        ID   ID                                                   Usage      |\n"
  "|=======================================================================================|\n"
  "|  No running processes found                                                             |\n"
  "+---------------------------------------------------------------------------------------+")
H(r"^nvidia-smi -L(\s+2>\s*/dev/null)?\s*$",
  f"GPU 0: NVIDIA A100 80GB PCIe (UUID: {g0['uuid']})\nGPU 1: NVIDIA A100 80GB PCIe (UUID: {g1['uuid']})")
H(r"^nvidia-smi -L\s*\|\s*wc -l\s*$", "2")
nvq = ""
for i, g in enumerate(M["gpus"]):
    nvq += (f"GPU {g['bus']}\n    Product Name                    : {g['model']}\n"
            f"    Product Brand                   : NVIDIA\n    Product Architecture          : Ampere\n"
            f"    Display Mode                    : Disabled\n    Display Active                  : Disabled\n"
            f"    Persistence Mode                : Enabled\n    Addressing Mode                 : None\n"
            f"    Bus Id                          : {g['bus']}\n    PCI Device Id                   : 0x20B510DE\n"
            f"    PCI Sub System Id               : 0x153310DE\n    GPU UUID                        : {g['uuid']}\n"
            f"    Serial Number                   : {g['serial']}\n    VBIOS Version                   : {g['vbios']}\n"
            f"    Driver Model\n        Current                           : N/A\n        Pending                         : N/A\n"
            "    GPU Operation Mode\n        Current                           : N/A\n        Pending                         : N/A\n"
            "    GPU Virtualization Mode\n        Virtualization Mode             : None\n        Host VGPU Mode                  : N/A\n"
            "    NVIDIA Driver Version           : " + M["nvidia_driver"] + "\n"
            "    FB Memory Usage\n        Total                             : " + str(g["mem_mb"]) + " MiB\n"
            "        Used                              : 0 MiB\n        Free                              : " + str(g["mem_mb"]) + " MiB\n"
            "    BAR1 Memory Usage\n        Total                             : 131072 MiB\n        Used                              : 1 MiB\n        Free                              : 131071 MiB\n"
            "    GPU Current Temp                  : " + str(g["temp_c"]) + " C\n"
            "    GPU Shutdown Temp                 : 98 C\n    Power Readings\n"
            "        Power Management                : Supported\n        Power Draw                      : " + g["power_w"] + " W\n"
            "        Power Limit                     : " + g["power_cap_w"] + " W\n"
            "    GPU Utilization\n        Gpu                               : 0 %\n        Memory                            : 0 %\n"
            "        Encoder                           : 0 %\n        Decoder                           : 0 %\n\n")
H(r"^nvidia-smi -q(\s+2>\s*/dev/null)?\s*$", "==============NVSMI LOG==============\n\nTimestamp                                 : {{now_nz}}\n"
  f"Driver Version                            : {M['nvidia_driver']}\nCUDA Version                              : {M['cuda']}\n\nAttached GPUs                             : 2\n\n" + nvq.rstrip())
H(r"^nvidia-smi -q\s*\|\s*grep .?Product Name.?\s*$", "Product Name                    : NVIDIA A100 80GB PCIe\nProduct Name                    : NVIDIA A100 80GB PCIe")
H(r"^nvidia-smi -q\s*\|\s*(grep -i?\s+'?(product name|memory|power|temp|utilization|uuid)'?|head -n ?\d+|wc -l)\s*$", nvq.rstrip())
H(r"^nvidia-smi --query-gpu=\S+\s+--format=csv\S*\s*$",
  "name, driver_version, memory.total, memory.used, utilization.gpu\n"
  "NVIDIA A100 80GB PCIe, " + M["nvidia_driver"] + ", 81920 MiB, 0 MiB, 0 %\n"
  "NVIDIA A100 80GB PCIe, " + M["nvidia_driver"] + ", 81920 MiB, 0 MiB, 0 %")
H(r"^cat /proc/driver/nvidia/version(\s+2>\s*/dev/null)?\s*$",
  f"NVRM version: NVIDIA UNIX x86_64 Kernel Module  {M['nvidia_driver']}  Wed May  1 22:04:42 UTC 2024\n"
  "GCC version:  gcc version 11.4.0 (Ubuntu 11.4.0-1ubuntu1~22.04)")
H(r"^cat /proc/driver/nvidia/gpus/\S+/information(\s+2>\s*/dev/null)?\s*$",
  f"Model: \t\t NVIDIA A100 80GB PCIe\nIRQ: \t\t 214\nGPU UUID: \t {g0['uuid']}\nVideo BIOS: \t {g0['vbios']}\nBus Type: \t PCIe\nDMA Size: \t 47 bits\nDMA Mask: \t 0x7fffffffffff\nBus Location: \t 0000:81:00.0\nDevice Minor: \t 0\nGPU Excluded: \t No")
H(r"^ls /dev/nvidia\S*(\s+2>\s*/dev/null)?\s*$", "/dev/nvidia0  /dev/nvidia1  /dev/nvidia-caps  /dev/nvidiactl  /dev/nvidia-modeset  /dev/nvidia-uvm")
H(r"^ls -l /dev/nvidia\S*(\s+2>\s*/dev/null)?\s*$",
  "crw-rw-rw- 1 root root 195,   0 Dec  9 03:00 /dev/nvidia0\n"
  "crw-rw-rw- 1 root root 195,   1 Dec  9 03:00 /dev/nvidia1\n"
  "crw-rw-rw- 1 root root 511,   0 Dec  9 03:00 /dev/nvidia-caps\n"
  "crw-rw-rw- 1 root root 195, 255 Dec  9 03:00 /dev/nvidiactl\n"
  "crw-rw-rw- 1 root root 195, 254 Dec  9 03:00 /dev/nvidia-modeset\n"
  "crw-rw-rw- 1 root root 511,   1 Dec  9 03:00 /dev/nvidia-uvm")
H(r"^nvcc --version(\s+2>\s*/dev/null)?\s*$", "nvcc: NVIDIA (R) Cuda compiler driver\nCopyright (c) 2005-2023 NVIDIA Corporation\nBuilt on Tue_Jun__6_19:39:23_PDT_2023\n" + M["nvcc"])
H(r"^nvcc -V(\s+2>\s*/dev/null)?\s*$", "nvcc: NVIDIA (R) Cuda compiler driver\nCopyright (c) 2005-2023 NVIDIA Corporation\nBuilt on Tue_Jun__6_19:39:23_PDT_2023\n" + M["nvcc"])
H(r"^lsmod \| grep -i? nvidia(\s+2>\s*/dev/null)?\s*$",
  "nvidia_uvm           1511424  0\nnvidia_drm             77824  0\nnvidia_modeset       1269760  1 nvidia_drm\nnvidia              57012224  2 nvidia_uvm,nvidia_modeset\ndrm_kms_helper        307200  2 nvidia_drm,ast\ndrm                   614400  3 nvidia_drm,drm_kms_helper,ast")
H(r"^lspci(\s+2>\s*/dev/null)?\s*$",
  "00:00.0 Host bridge: Intel Corporation Ice Lake DMI3 Registers (rev 01)\n"
  "00:01.0 PCI bridge: Intel Corporation Ice Lake PCIe Root Port (rev 01)\n"
  "03:00.0 Ethernet controller: Intel Corporation Ethernet Controller X710 for 10GbE SFP+ (rev 02)\n"
  "03:00.1 Ethernet controller: Intel Corporation Ethernet Controller X710 for 10GbE SFP+ (rev 02)\n"
  "04:00.0 RAID bus controller: Broadcom / LSI MegaRAID 12GSAS/PCIe Secure SAS38xx\n"
  "05:00.0 Non-Volatile memory controller: Micron Technology Inc 7450 PRO NVMe SSD (rev 01)\n"
  "17:00.0 VGA compatible controller: ASPEED Technology, Inc. ASPEED Graphics Family (rev 52)\n"
  "17:00.1 USB controller: ASPEED Technology, Inc. AST1150 PCI-to-USB Bridge (rev 06)\n"
  "81:00.0 3D controller: NVIDIA Corporation GA100 [A100 PCIe 80GB] (rev a1)\n"
  "c1:00.0 3D controller: NVIDIA Corporation GA100 [A100 PCIe 80GB] (rev a1)")
H(r"^lspci\s*\|\s*(e?grep -i? ?'?(vga|video)')(\s+2>\s*/dev/null)?\s*$",
  "17:00.0 VGA compatible controller: ASPEED Technology, Inc. ASPEED Graphics Family (rev 52)")
H(r"^lspci\s*\|\s*(e?grep -i? ?'?(nvidia|3d)')(\s+2>\s*/dev/null)?\s*$",
  "81:00.0 3D controller: NVIDIA Corporation GA100 [A100 PCIe 80GB] (rev a1)\n"
  "c1:00.0 3D controller: NVIDIA Corporation GA100 [A100 PCIe 80GB] (rev a1)")
H(r"^lspci\s*\|\s*(e?grep -i? ?'?vga|nvidia|3d|display)'?(\s+2>\s*/dev/null)?\s*$",
  "17:00.0 VGA compatible controller: ASPEED Technology, Inc. ASPEED Graphics Family (rev 52)\n"
  "81:00.0 3D controller: NVIDIA Corporation GA100 [A100 PCIe 80GB] (rev a1)\n"
  "c1:00.0 3D controller: NVIDIA Corporation GA100 [A100 PCIe 80GB] (rev a1)")
H(r"^lspci -nn(\s+2>\s*/dev/null)?\s*$",
  "00:00.0 Host bridge [0600]: Intel Corporation Ice Lake DMI3 Registers [8086:09a4] (rev 01)\n"
  "00:01.0 PCI bridge [0604]: Intel Corporation Ice Lake PCIe Root Port [8086:09a8] (rev 01)\n"
  "03:00.0 Ethernet controller [0200]: Intel Corporation Ethernet Controller X710 for 10GbE SFP+ [8086:15ff] (rev 02)\n"
  "03:00.1 Ethernet controller [0200]: Intel Corporation Ethernet Controller X710 for 10GbE SFP+ [8086:15ff] (rev 02)\n"
  "04:00.0 RAID bus controller [0104]: Broadcom / LSI MegaRAID 12GSAS/PCIe Secure SAS38xx [1000:0014]\n"
  "05:00.0 Non-Volatile memory controller [0108]: Micron Technology Inc 7450 PRO NVMe SSD [1344:5410] (rev 01)\n"
  "17:00.0 VGA compatible controller [0300]: ASPEED Technology, Inc. ASPEED Graphics Family [1a03:2000] (rev 52)\n"
  "17:00.1 USB controller [0c03]: ASPEED Technology, Inc. AST1150 PCI-to-USB Bridge [1a03:1150] (rev 06)\n"
  "81:00.0 3D controller [0302]: NVIDIA Corporation GA100 [A100 PCIe 80GB] [10de:20b5] (rev a1)\n"
  "c1:00.0 3D controller [0302]: NVIDIA Corporation GA100 [A100 PCIe 80GB] [10de:20b5] (rev a1)")
H(r"^lspci -k(\s+2>\s*/dev/null)?\s*$",
  "00:00.0 Host bridge: Intel Corporation Ice Lake DMI3 Registers (rev 01)\n"
  "00:01.0 PCI bridge: Intel Corporation Ice Lake PCIe Root Port (rev 01)\n\tKernel driver in use: pcieport\n"
  "03:00.0 Ethernet controller: Intel Corporation Ethernet Controller X710 for 10GbE SFP+ (rev 02)\n\tSubsystem: Intel Corporation Ethernet 10G 2P X710 Adapter\n\tKernel driver in use: i40e\n\tKernel modules: i40e\n"
  "03:00.1 Ethernet controller: Intel Corporation Ethernet Controller X710 for 10GbE SFP+ (rev 02)\n\tSubsystem: Intel Corporation Ethernet 10G 2P X710 Adapter\n\tKernel driver in use: i40e\n\tKernel modules: i40e\n"
  "04:00.0 RAID bus controller: Broadcom / LSI MegaRAID 12GSAS/PCIe Secure SAS38xx\n\tKernel driver in use: megaraid_sas\n\tKernel modules: megaraid_sas\n"
  "05:00.0 Non-Volatile memory controller: Micron Technology Inc 7450 PRO NVMe SSD (rev 01)\n\tKernel driver in use: nvme\n\tKernel modules: nvme\n"
  "17:00.0 VGA compatible controller: ASPEED Technology, Inc. ASPEED Graphics Family (rev 52)\n\tSubsystem: Super Micro Computer Inc ASPEED Graphics Family\n\tKernel driver in use: ast\n\tKernel modules: ast\n"
  "17:00.1 USB controller: ASPEED Technology, Inc. AST1150 PCI-to-USB Bridge (rev 06)\n\tKernel driver in use: ohci-pci\n\tKernel modules: ohci_pci\n"
  "81:00.0 3D controller: NVIDIA Corporation GA100 [A100 PCIe 80GB] (rev a1)\n\tSubsystem: NVIDIA Corporation GA100 [A100 PCIe 80GB]\n\tKernel driver in use: nvidia\n\tKernel modules: nvidiafb, nouveau, nvidia_drm, nvidia\n"
  "c1:00.0 3D controller: NVIDIA Corporation GA100 [A100 PCIe 80GB] (rev a1)\n\tSubsystem: NVIDIA Corporation GA100 [A100 PCIe 80GB]\n\tKernel driver in use: nvidia\n\tKernel modules: nvidiafb, nouveau, nvidia_drm, nvidia")
H(r"^lspci -v(\s+2>\s*/dev/null)?\s*$",
  "00:00.0 Host bridge: Intel Corporation Ice Lake DMI3 Registers (rev 01)\n\tSubsystem: Super Micro Computer Inc Ice Lake DMI3 Registers\n\tFlags: bus master, fast devsel, latency 0\n\n"
  "03:00.0 Ethernet controller: Intel Corporation Ethernet Controller X710 for 10GbE SFP+ (rev 02)\n\tSubsystem: Intel Corporation Ethernet 10G 2P X710 Adapter\n\tFlags: bus master, fast devsel, latency 0, IRQ 18, NUMA node 0\n\tMemory at ae000000 (64-bit, prefetchable) [size=16M]\n\tMemory at b0010000 (64-bit, prefetchable) [size=64K]\n\tExpansion ROM at b0800000 [disabled] [size=512K]\n\tCapabilities: [40] Power Management version 3\n\tKernel driver in use: i40e\n\n"
  "04:00.0 RAID bus controller: Broadcom / LSI MegaRAID 12GSAS/PCIe Secure SAS38xx\n\tFlags: bus master, fast devsel, latency 0, IRQ 24, NUMA node 0\n\tI/O ports at 3000 [size=256]\n\tMemory at b3900000 (64-bit, non-prefetchable) [size=1M]\n\tKernel driver in use: megaraid_sas\n\n"
  "17:00.0 VGA compatible controller: ASPEED Technology, Inc. ASPEED Graphics Family (rev 52) (prog-if 00 [VGA controller])\n\tSubsystem: Super Micro Computer Inc ASPEED Graphics Family\n\tFlags: bus master, fast devsel, latency 0, IRQ 16\n\tMemory at 9c000000 (32-bit, non-prefetchable) [size=16M]\n\tMemory at 9d000000 (32-bit, non-prefetchable) [size=128K]\n\tI/O ports at 2000 [size=128]\n\tKernel driver in use: ast\n\n"
  "81:00.0 3D controller: NVIDIA Corporation GA100 [A100 PCIe 80GB] (rev a1)\n\tSubsystem: NVIDIA Corporation GA100 [A100 PCIe 80GB]\n\tFlags: bus master, fast devsel, latency 0, IRQ 155, NUMA node 0\n\tMemory at d4000000 (32-bit, non-prefetchable) [size=16M]\n\tMemory at 381fc0000000 (64-bit, prefetchable) [size=64G]\n\tMemory at 382040000000 (64-bit, prefetchable) [size=32M]\n\tKernel driver in use: nvidia\n\tKernel modules: nvidiafb, nouveau, nvidia_drm, nvidia\n\n"
  "c1:00.0 3D controller: NVIDIA Corporation GA100 [A100 PCIe 80GB] (rev a1)\n\tSubsystem: NVIDIA Corporation GA100 [A100 PCIe 80GB]\n\tFlags: bus master, fast devsel, latency 0, IRQ 156, NUMA node 1\n\tMemory at dc000000 (32-bit, non-prefetchable) [size=16M]\n\tMemory at 383fc0000000 (64-bit, prefetchable) [size=64G]\n\tMemory at 384040000000 (64-bit, prefetchable) [size=32M]\n\tKernel driver in use: nvidia\n\tKernel modules: nvidiafb, nouveau, nvidia_drm, nvidia")

# ---------- network ----------

n = M["net"]
H(r"^(ip a|ip addr|ip addr show|ip address)(\s+2>\s*/dev/null)?\s*$",
  "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
  "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
  "    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n"
  "    inet6 ::1/128 scope host \n       valid_lft forever preferred_lft forever\n"
  f"2: {n['wan_if']}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 1000\n"
  f"    link/ether {n['wan_mac']} brd ff:ff:ff:ff:ff:ff\n"
  f"    inet {n['public_ip']}/{n['public_prefix']} brd 185.220.101.255 scope global {n['wan_if']}\n"
  "       valid_lft forever preferred_lft forever\n"
  "    inet6 fe80::ae1f:6bff:fe8c:2d4e/64 scope link \n       valid_lft forever preferred_lft forever\n"
  f"3: {n['lan_if']}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 1000\n"
  f"    link/ether {n['lan_mac']} brd ff:ff:ff:ff:ff:ff\n"
  f"    inet {n['lan_ip']}/{n['lan_prefix']} brd 10.20.255.255 scope global {n['lan_if']}\n"
  "       valid_lft forever preferred_lft forever\n"
  "4: docker0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP group default \n"
  "    link/ether 02:42:9c:14:a2:31 brd ff:ff:ff:ff:ff:ff\n"
  "    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\n"
  "       valid_lft forever preferred_lft forever")
H(r"^ifconfig(\s+-a)?(\s+2>\s*/dev/null)?\s*$",
  f"{n['wan_if']}: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
  f"        inet {n['public_ip']}  netmask 255.255.255.0  broadcast 185.220.101.255\n"
  "        inet6 fe80::ae1f:6bff:fe8c:2d4e  prefixlen 64  scopeid 0x20<link>\n"
  f"        ether {n['wan_mac']}  txqueuelen 1000  (Ethernet)\n"
  "        RX packets 84124011  bytes 92412411821 (92.4 GB)\n"
  "        RX errors 0  dropped 12  overruns 0  frame 0\n"
  "        TX packets 61244012  bytes 41284120120 (41.2 GB)\n"
  "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n"
  f"{n['lan_if']}: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
  f"        inet {n['lan_ip']}  netmask 255.255.0.0  broadcast 10.20.255.255\n"
  f"        ether {n['lan_mac']}  txqueuelen 1000  (Ethernet)\n"
  "        RX packets 41284012  bytes 8241201441 (8.2 GB)\n"
  "        RX errors 0  dropped 4  overruns 0  frame 0\n"
  "        TX packets 30412041  bytes 5128402104 (5.1 GB)\n"
  "        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n"
  "docker0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
  "        inet 172.17.0.1  netmask 255.255.0.0  broadcast 172.17.255.255\n"
  "        ether 02:42:9c:14:a2:31  txqueuelen 0  (Ethernet)\n"
  "        RX packets 8412  bytes 412841 (412.8 KB)\n        RX errors 0  dropped 0  overruns 0  frame 0\n"
  "        TX packets 9120  bytes 1041241 (1.0 MB)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n"
  "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\n"
  "        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n        loop  txqueuelen 1000  (Local Loopback)\n"
  "        RX packets 2412041  bytes 812841201 (812.8 MB)\n        RX errors 0  dropped 0  overruns 0  frame 0\n"
  "        TX packets 2412041  bytes 812841201 (812.8 MB)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0")
H(r"^(ip route|ip r)(\s+2>\s*/dev/null)?\s*$",
  f"default via {n['public_gw']} dev {n['wan_if']} proto static \n"
  f"{n['lan_ip'].rsplit('.', 2)[0]}.0.0/16 dev {n['lan_if']} proto kernel scope link src {n['lan_ip']} \n"
  f"185.220.101.0/24 dev {n['wan_if']} proto kernel scope link src {n['public_ip']} \n"
  "172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1")
H(r"^(route -n|netstat -rn)(\s+2>\s*/dev/null)?\s*$",
  "Kernel IP routing table\n"
  "Destination     Gateway         Genmask         Flags Metric Ref    Use Iface\n"
  f"0.0.0.0         {n['public_gw']}   0.0.0.0         UG    0      0        0 {n['wan_if']}\n"
  f"10.20.0.0       0.0.0.0         255.255.0.0     U     0      0        0 {n['lan_if']}\n"
  f"185.220.101.0   0.0.0.0         255.255.255.0   U     0      0        0 {n['wan_if']}\n"
  "172.17.0.0      0.0.0.0         255.255.0.0     U     0      0        0 docker0")
H(r"^(ip link|ip l|ip link show)(\s+2>\s*/dev/null)?\s*$",
  "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\n"
  "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
  f"2: {n['wan_if']}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DEFAULT group default qlen 1000\n"
  f"    link/ether {n['wan_mac']} brd ff:ff:ff:ff:ff:ff\n"
  f"3: {n['lan_if']}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DEFAULT group default qlen 1000\n"
  f"    link/ether {n['lan_mac']} brd ff:ff:ff:ff:ff:ff\n"
  "4: docker0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default \n"
  "    link/ether 02:42:9c:14:a2:31 brd ff:ff:ff:ff:ff:ff")
H(r"^(ip neigh|ip neighbor|arp -a|arp -n)(\s+2>\s*/dev/null)?\s*$",
  f"{n['public_gw']} dev {n['wan_if']} lladdr 84:16:f9:02:11:40 REACHABLE\n"
  f"10.20.0.12 dev {n['lan_if']} lladdr 3c:ec:ef:44:12:09 STALE\n"
  f"10.20.6.41 dev {n['lan_if']} lladdr 52:54:00:9a:31:2c STALE")
H(r"^cat /etc/hosts(\s+2>\s*/dev/null)?\s*$",
  f"127.0.0.1 localhost\n127.0.1.1 {M['hostname']}\n"
  "::1 ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters")
H(r"^cat /etc/issue(\s+2>\s*/dev/null)?\s*$", M["os"]["pretty"] + " \\n \\l")
H(r"^hostnamectl(\s+2>\s*/dev/null)?\s*$",
  f" Static hostname: {M['hostname']}\n       Icon name: computer-server\n         Chassis: server\n"
  "      Machine ID: 3c8f2a1d9e4b47c5a812f6d0e9b31a42\n         Boot ID: 8f21c4a03d9e4b72a5f10e63c8d291a4\n"
  f"Operating System: {M['os']['pretty']}\n          Kernel: Linux {M['kernel']['release']}\n    Architecture: x86-64\n"
  f" Hardware Vendor: {M['dmi']['sys_vendor']}\n  Hardware Model: {M['dmi']['product_name']}")
H(r"^systemd-detect-virt(\s+2>\s*/dev/null)?\s*$", "none")
H(r"^cat /etc/machine-id(\s+2>\s*/dev/null)?\s*$", "3c8f2a1d9e4b47c5a812f6d0e9b31a42")
H(r"^cat /proc/sys/kernel/random/boot_id(\s+2>\s*/dev/null)?\s*$", "8f21c4a0-3d9e-4b72-a5f1-0e63c8d291a4")
H(r"^cat /proc/sys/kernel/random/uuid(\s+2>\s*/dev/null)?\s*$", "5c9a71f2-6b3e-4d08-92a7-1f4e8b62c735")
H(r"^cat /proc/sys/kernel/ostype(\s+2>\s*/dev/null)?\s*$", "Linux")
H(r"^cat /proc/sys/kernel/version(\s+2>\s*/dev/null)?\s*$", M["kernel"]["version"])
H(r"^cat /proc/sys/kernel/pid_max(\s+2>\s*/dev/null)?\s*$", "4194304")
H(r"^cat /proc/sys/kernel/threads-max(\s+2>\s*/dev/null)?\s*$", str(mi[0] * 4 // 1024))
H(r"^cat /proc/sys/kernel/domainname(\s+2>\s*/dev/null)?\s*$", "(none)")
H(r"^cat /proc/sys/kernel/panic(\s+2>\s*/dev/null)?\s*$", "0")
H(r"^(ss -tlnp?|ss -lnt|netstat -tlnp?|netstat -lnt)(\s+2>\s*/dev/null)?\s*$",
  "State     Recv-Q    Send-Q      Local Address:Port      Peer Address:Port   Process\n"
  "LISTEN    0         4096        127.0.0.53%lo:53             0.0.0.0:*\n"
  "LISTEN    0         128         127.0.0.1:6379           0.0.0.0:*\n"
  "LISTEN    0         4096              0.0.0.0:22             0.0.0.0:*\n"
  "LISTEN    0         511               0.0.0.0:443            0.0.0.0:*\n"
  "LISTEN    0         511               0.0.0.0:8088           0.0.0.0:*\n"
  "LISTEN    0         128         127.0.0.1:5432           0.0.0.0:*\n"
  "LISTEN    0         4096              0.0.0.0:9100           0.0.0.0:*\n"
  "LISTEN    0         4096        127.0.0.1:6333           0.0.0.0:*\n"
  "LISTEN    0         4096              0.0.0.0:2375           0.0.0.0:*\n"
  "LISTEN    0         4096        127.0.0.1:11434          0.0.0.0:*\n"
  "LISTEN    0         511               0.0.0.0:80             0.0.0.0:*")
H(r"^cat /etc/resolv\.conf(\s+2>\s*/dev/null)?\s*$",
  f"nameserver {n['dns'][0]}\nnameserver {n['dns'][1]}\nsearch {M['fqdn'].split('.', 1)[1]}")

# ---------- reachability & speed (all simulated: nothing ever leaves the box) ----------

H(r"^ping (?:-\S+ )*(?:\d+ )?(\S+)$",
  "PING {{m1}} (93.184.216.34) 56(84) bytes of data.\n64 bytes from {{m1}} (93.184.216.34): icmp_seq=1 ttl=57 time=8.21 ms\n"
  "64 bytes from {{m1}} (93.184.216.34): icmp_seq=2 ttl=57 time=7.84 ms\n64 bytes from {{m1}} (93.184.216.34): icmp_seq=3 ttl=57 time=8.02 ms\n"
  "64 bytes from {{m1}} (93.184.216.34): icmp_seq=4 ttl=57 time=7.91 ms\n\n"
  "--- {{m1}} ping statistics ---\n4 packets transmitted, 4 received, 0% packet loss, time 3004ms\nrtt min/avg/max/mdev = 7.840/7.965/8.210/0.148 ms")
H(r"^(traceroute|tracert|mtr) ?(\S*)$",
  "traceroute to {{m2}} (93.184.216.34), 30 hops max, 60 byte packets\n"
  f" 1  {n['public_gw']}  0.412 ms  0.401 ms  0.389 ms\n"
  " 2  10.255.4.2  1.204 ms  1.198 ms  1.187 ms\n 3  85.184.8.201  4.122 ms  4.107 ms  4.088 ms\n"
  " 4  93.184.216.34  8.021 ms  7.994 ms  7.982 ms")

H(r"^(speedtest|speedtest-cli|ookla-speedtest)(\s+--simple)?(\s+2>\s*/dev/null)?\s*$",
  "{{sleep:3}}Retrieving speedtest.net configuration...\nTesting from Datacamp Limited (185.220.101.4)...\n"
  "Retrieving speedtest.net server list...\nSelecting best server based on ping...\n"
  "Hosted by 23M GmbH (Frankfurt am Main) [1.21 km]: 4.312 ms\n"
  "Testing download speed................................................................................\n"
  "Download: 943.12 Mbit/s\nTesting upload speed......................................................................................\n"
  "Upload: 891.44 Mbit/s")

# anything piped into a shell: pretend the download ran and printed nothing
H(r"^(curl|wget|busybox wget|fetch|lwp-download)\s+(-\S+\s+)*\S+\s*\|\s*(sudo\s+)?(sh|bash|perl|python\d?|ash|dash|zsh)\b.*$",
  "{{sleep:2}}")
H(r"^curl\s+(-\S*\s+)*(https?://)?ipinfo\.io/org\s*$", "AS60068 Datacamp Limited")
H(r"^curl\s+(-\S*\s+)*(https?://)?ipinfo\.io/ip\s*$", n["public_ip"])
H(r"^curl\s+(-\S*\s+)*(https?://)?ipinfo\.io(/?|/json)\s*$",
  '{\n  "ip": "185.220.101.4",\n  "city": "Frankfurt am Main",\n  "region": "Hesse",\n  "country": "DE",\n  "loc": "50.1109,8.6821",\n  "org": "AS60068 Datacamp Limited",\n  "postal": "60313",\n  "timezone": "Europe/Berlin",\n  "readme": "https://ipinfo.io/missingauth"\n}')
IP_ECHO = "(ifconfig\\.me|icanhazip\\.com|api\\.ipify\\.org|checkip\\.amazonaws\\.com|ipecho\\.net/plain|wtfismyip\\.com/text|ident\\.me|ifconfig\\.co)"
H(r"^(curl|wget|busybox wget)\s+(-\S*\s+)*(https?://)?" + IP_ECHO + r"(/?)\s*$",
  n["public_ip"])
H(r"^dig .*myip\.opendns\.com.*$", n["public_ip"])
H(r"^nslookup\s+(myip\S*|icanhazip\S*|ifconfig\S*)\s*$", n["public_ip"])
H(r"^nslookup\s+(\S+)\s*$",
  f"Server:\t\t{n['dns'][0]}\nAddress:\t{n['dns'][0]}#53\n\nNon-authoritative answer:\nName:\t{{{{m1}}}}\nAddress: 93.184.216.34")
H(r"^host\s+(\S+)\s*$", "{{m1}} has address 93.184.216.34")
H(r"^curl\s+(-\S*\s+)*(?:\S+\s+)?https?://(speed\.hetzner\.de|cachefly\.cachefly\.net|proof\.ovh\.net|download\.thinkbroadband\.com|ipv4\.download\.thinkbroadband\.com)/\S*\s*$",
  "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
  "                                 Dload  Upload   Total   Spent    Left  Speed\n"
  "100  100M  100  100M    0     0  95.4M      0  0:00:01  0:00:01 --:--:-- 95.4M")
H(r"^wget\s+(-\S*\s+)*(?:\S+\s+)?https?://(speed\.hetzner\.de|cachefly\.cachefly\.net|proof\.ovh\.net|download\.thinkbroadband\.com|ipv4\.download\.thinkbroadband\.com)/\S*\s*$",
  "{{sleep:1}}--2026-12-15 09:41:12--  https://speed.hetzner.de/100MB.bin\nResolving speed.hetzner.de (speed.hetzner.de)... 88.198.248.254, 2a01:4f8:0:59f8::2\n"
  "Connecting to speed.hetzner.de (speed.hetzner.de)|88.198.248.254|:443... connected.\nHTTP request sent, awaiting response... 200 OK\n"
  "Length: 104857600 (100M) [application/octet-stream]\nSaving to: '100MB.bin'\n\n"
  "100MB.bin         100%[===================>] 100.00M  95.4MB/s    in 1.1s\n\n"
  "2026-12-15 09:41:13 (95.4 MB/s) - '100MB.bin' saved [104857600/104857600]")
# hosts that cannot resolve: no dot and not an IP, or a reserved TLD
BADHOST = r"(?:[A-Za-z0-9-]+|[^/\s:]+\.(?:invalid|local|localdomain|test|example|internal))"
H(r"^(?:wget|busybox wget)\s+(?:-\S*\s+)*(?:https?|ftp)://(" + BADHOST + r")(?::\d+)?(?:/\S*)?\s*$",
  "--2026-12-15 09:41:12--  http://{{m1}}/\nResolving {{m1}} ({{m1}})... failed: Name or service not known.\n"
  "wget: unable to resolve host address '{{m1}}'")
H(r"^curl\s+(?:-\S*\s+)*(?:https?|ftp)://(" + BADHOST + r")(?::\d+)?(?:/\S*)?\s*$",
  "curl: (6) Could not resolve host: {{m1}}")
# generic downloads: resolve + connect + fast save, all simulated
H(r"^(wget|busybox wget)\s+(-\S*\s+)*(?:\S+\s+)?(?:https?|ftp)://([^/\s]+)(/\S*)?\s*$",
  "{{sleep:1}}--2026-12-15 09:41:12--  http://{{m3}}/\nResolving {{m3}} ({{m3}})... 185.220.101.2\n"
  "Connecting to {{m3}} ({{m3}})|185.220.101.2|:80... connected.\nHTTP request sent, awaiting response... 200 OK\n"
  "Length: 5120K (5.0M) [application/octet-stream]\nSaving to: '{{m4_base}}'\n\n"
  "{{m4_base}}           100%[===================>]   5.00M  92.4MB/s    in 0.05s\n\n"
  "2026-12-15 09:41:13 (92.4 MB/s) - '{{m4_base}}' saved [5242880/5242880]")
# curl to the terminal prints the body only, like the real one: the meter
# goes to stderr and only shows when the output goes to a file or a pipe
# (the fake filesystem answers -o/-O). Options are flags only (no -o FILE).
CURL_T = r"^curl\s+(?:-[A-Za-z]+\s+)*(?:https?|ftp)://[^/\s]+"
H(CURL_T + r"/\S*\.(?:sh|bash|pl|py)\s*$",
  "#!/bin/sh\n# installer\ncd /tmp || cd /var/tmp\nARCH=$(uname -m)\necho \"installing for $ARCH\"\nexit 0")
H(CURL_T + r"(?:/\S*\.(?:html?|php|txt|json|xml))?/?\s*$",
  "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n"
  "<hr><center>nginx</center>\r\n</body>\r\n</html>")
H(CURL_T + r"/\S*\s*$",
  "Warning: Binary output can mess up your terminal. Use \"--output -\" to tell \n"
  "Warning: curl to output it to your terminal anyway, or consider \"--output \n"
  "Warning: <FILE>\" to save to a file.")
# outbound interactive connections hang then time out
H(r"^ssh\s+(-\S+\s+)*(\S+@)?(\S+)\s*$", "{{sleep:8}}ssh: connect to host {{m3}} port 22: Connection timed out")
H(r"^scp\s+.*$", "{{sleep:8}}lost connection")
H(r"^sftp\s+(-\S+\s+)*(\S+@)?(\S+)\s*$", "{{sleep:8}}sftp: connect to host {{m3}}: Connection timed out")
H(r"^(ftp|telnet)\s+(\S+)(\s+\d+)?\s*$", "{{sleep:8}}Trying {{m2}}...\ntelnet: Unable to connect to remote host: Connection timed out")
H(r"^(nc|netcat|ncat)\s+.*$", "{{sleep:6}}")

# ---------- storage & system listing ----------

H(r"^lsblk(\s+-a)?(\s+2>\s*/dev/null)?\s*$",
  "NAME        MAJ:MIN RM   SIZE RO TYPE  MOUNTPOINTS\n"
  "sda           8:0    0   3.7T  0 disk  \n└─sda1        8:1    0   3.7T  0 part  \n"
  "sdb           8:16   0   3.7T  0 disk  \n└─sdb1        8:17   0   3.7T  0 part  \n"
  "md1           9:1    0   7.3T  0 raid0 /srv\n"
  "nvme0n1     259:0    0   1.8T  0 disk  \n├─nvme0n1p1 259:1    0   512M  0 part  /boot/efi\n"
  "├─nvme0n1p2 259:2    0     8G  0 part  [SWAP]\n└─nvme0n1p3 259:3    0   1.8T  0 part  \n"
  "nvme1n1     259:4    0   1.8T  0 disk  \n└─nvme1n1p1 259:5    0   1.8T  0 part  \n"
  "md0           9:0    0   3.6T  0 raid0 /")
H(r"^cat /proc/mdstat(\s+2>\s*/dev/null)?\s*$",
  "Personalities : [raid0] \nmd0 : active raid0 nvme1n1p1[1] nvme0n1p3[0]\n      3868266496 blocks super 1.2 512k chunks\n\n"
  "md1 : active raid0 sdb1[1] sda1[0]\n      7908210688 blocks super 1.2 512k chunks\n\nunused devices: <none>")
H(r"^cat /proc/swaps(\s+2>\s*/dev/null)?\s*$",
  "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/dev/nvme0n1p2                          partition\t8388608\t\t0\t\t-2")
H(r"^(swapon --show|swapon -s)(\s+2>\s*/dev/null)?\s*$",
  "NAME           TYPE       SIZE USED PRIO\n/dev/nvme0n1p2 partition   8G   0B   -2")
H(r"^mount\s*$",
  "sysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)\nproc on /proc type proc (rw,nosuid,nodev,noexec,relatime)\n"
  "udev on /dev type devtmpfs (rw,nosuid,relatime,size=131975680k,nr_inodes=32993920,mode=755)\n"
  "devpts on /dev/pts type devpts (rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000)\n"
  "tmpfs on /run type tmpfs (rw,nosuid,nodev,noexec,relatime,size=26424116k,mode=755)\n"
  "/dev/md0 on / type ext4 (rw,relatime)\n"
  "securityfs on /sys/kernel/security type securityfs (rw,nosuid,nodev,noexec,relatime)\n"
  "tmpfs on /dev/shm type tmpfs (rw,nosuid,nodev)\ntmpfs on /run/lock type tmpfs (rw,nosuid,nodev,noexec,relatime,size=5120k)\n"
  "cgroup2 on /sys/fs/cgroup type cgroup2 (rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot)\n"
  "pstore on /sys/fs/pstore type pstore (rw,nosuid,nodev,noexec,relatime)\n"
  "efivarfs on /sys/firmware/efi/efivars type efivarfs (rw,nosuid,nodev,noexec,relatime)\n"
  "bpf on /sys/fs/bpf type bpf (rw,nosuid,nodev,noexec,relatime,mode=700)\n"
  "systemd-1 on /proc/sys/fs/binfmt_misc type autofs (rw,relatime,fd=29,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=3124)\n"
  "hugetlbfs on /dev/hugepages type hugetlbfs (rw,relatime,pagesize=2M)\n"
  "mqueue on /dev/mqueue type mqueue (rw,nosuid,nodev,noexec,relatime)\n"
  "debugfs on /sys/kernel/debug type debugfs (rw,nosuid,nodev,noexec,relatime)\n"
  "tracefs on /sys/kernel/tracing type tracefs (rw,nosuid,nodev,noexec,relatime)\n"
  "fusectl on /sys/fs/fuse/connections type fusectl (rw,nosuid,nodev,noexec,relatime)\n"
  "configfs on /sys/kernel/config type configfs (rw,nosuid,nodev,noexec,relatime)\n"
  "/dev/md1 on /srv type ext4 (rw,relatime)\n"
  "/dev/nvme0n1p1 on /boot/efi type vfat (rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=iso8859-1,shortname=mixed,errors=remount-ro)\n"
  "binfmt_misc on /proc/sys/fs/binfmt_misc type binfmt_misc (rw,nosuid,nodev,noexec,relatime)\n"
  "tmpfs on /run/user/0 type tmpfs (rw,nosuid,nodev,relatime,size=26424116k,nr_inodes=6606029,mode=700)\n"
  "overlay on /var/lib/docker/overlay2 type overlay (rw,relatime,lowerdir=/var/lib/docker/overlay2/l,upperdir=/var/lib/docker/overlay2/u,workdir=/var/lib/docker/overlay2/w)")
H(r"^(ls|dir|ls /root/?)(\s+2>\s*/dev/null)?\s*$", "")
H(r"^(ls -[alF]+|ll)(\s+2>\s*/dev/null)?\s*$",
  "total 32\ndrwx------  5 root root 4096 Dec 15 09:41 .\ndrwxr-xr-x 21 root root 4096 Nov  2  2023 ..\n"
  "-rw-------  1 root root 3214 Dec 15 08:44 .bash_history\n-rw-r--r--  1 root root 3106 Oct 15  2023 .bashrc\n"
  "drwx------  3 root root 4096 Dec  9 03:00 .cache\n-rw-------  1 root root   46 Nov 28 14:22 .my.cnf\n"
  "-rw-r--r--  1 root root  161 Oct 15  2023 .profile\ndrwx------  2 root root 4096 Nov  2  2023 .ssh\n"
  "drwxr-xr-x  3 root root 4096 Nov  2  2023 snap")
H(r"^ls /(\s+2>\s*/dev/null)?\s*$",
  "bin   dev  home  lib    lib64   lost+found  mnt  proc  run   srv  sys  usr\n"
  "boot  etc  init  lib32  libx32  media       opt  root  sbin  snap  tmp  var")
H(r"^ls -la? /\s*$",
  "total 2097156\ndrwxr-xr-x  21 root root       4096 Nov  2  2023 .\ndrwxr-xr-x  21 root root       4096 Nov  2  2023 ..\n"
  "lrwxrwxrwx   1 root root          7 Nov  2  2023 bin -> usr/bin\ndrwxr-xr-x   5 root root       4096 Dec  9 03:00 boot\n"
  "drwxr-xr-x  22 root root       4880 Dec 15 09:41 dev\ndrwxr-xr-x 124 root root      12288 Dec 14 12:02 etc\n"
  "drwxr-xr-x   5 root root       4096 Nov  2  2023 home\ndrwx------   8 root root       4096 Dec 15 09:41 root\n"
  "drwxr-xr-x   9 root root       4096 Nov  2  2023 srv\ndr-xr-xr-x  13 root root          0 Dec 15 09:41 sys\n"
  "drwxrwxrwt  24 root root       4096 Dec 15 09:41 tmp\ndrwxr-xr-x  14 root root       4096 Nov  2  2023 usr\n"
  "drwxr-xr-x  16 root root       4096 Dec  9 03:00 var")
H(r"^ls -la? /srv/invoices/?\s*$",
  "total 4456448\ndrwxr-xr-x 2 root root       4096 Nov 28 14:22 .\ndrwxr-xr-x 9 root root       4096 Nov  2  2023 ..\n"
  "-rw-r--r-- 1 root root 1843290112 Mar  2  2026 2023_annual.zip\n-rw-r--r-- 1 root root  482011441 Apr 30  2026 2024_Q1.zip\n"
  "-rw-r--r-- 1 root root  511284092 Jul 31  2026 2024_Q2.zip\n-rw-r--r-- 1 root root   22418809 Nov 28 14:22 vip_clients.xlsx\n"
  "-rw-r--r-- 1 root root        214 Nov 28 14:22 bank_credentials.txt")
H(r"^ls /srv/invoices/?\s*$", "2023_annual.zip  2024_Q1.zip  2024_Q2.zip  bank_credentials.txt  vip_clients.xlsx")
H(r"^cat /srv/invoices/bank_credentials\.txt(\s+2>\s*/dev/null)?\s*$",
  "office home banking - user: accounting  pass: Spr1ngtime!2024")
H(r"^(crontab -l|crontab -u root -l)(\s+2>\s*/dev/null)?\s*$", "no crontab for root")
H(r"^lsmod(\s+2>\s*/dev/null)?\s*$",
  "Module                  Size  Used by\nnvidia_uvm           1511424  0\nnvidia_drm             77824  0\n"
  "nvidia_modeset       1269760  1 nvidia_drm\nnvidia              57012224  2 nvidia_uvm,nvidia_modeset\n"
  "drm_kms_helper        307200  2 nvidia_drm,ast\ndrm                   614400  3 nvidia_drm,drm_kms_helper,ast\n"
  "ast                    77824  1\nipmi_msghandler       114688  1 ast\nxfs                1912832  0\n"
  "raid0                  24576  2\nmd_mod                184320  1 raid0\nx86_pkg_temp_thermal    20480  0\n"
  "ip_tables              32768  0\nx_tables               53248  1 ip_tables")
H(r"^docker ps(\s+-a)?(\s+2>\s*/dev/null)?\s*$",
  "CONTAINER ID   IMAGE                          COMMAND                  CREATED       STATUS         PORTS                                       NAMES\n"
  "3f1c9e2a7b4d   postgres:15                    \"docker-entrypoint.s…\"   6 weeks ago   Up 6 weeks     127.0.0.1:5432->5432/tcp                    billing-db\n"
  "8a2d5c7e1f90   backupoffice/billing-api:2.3   \"./api --serve\"          6 weeks ago   Up 6 weeks     0.0.0.0:8088->8080/tcp                      billing-api\n"
  "c47b1e93d2a6   nginx:1.25                     \"/docker-entrypoint.…\"   6 weeks ago   Up 6 weeks     0.0.0.0:80->80/tcp, 0.0.0.0:443->443/tcp    nginx")
H(r"^docker images(\s+2>\s*/dev/null)?\s*$",
  "REPOSITORY                TAG       IMAGE ID       CREATED       SIZE\npostgres                  15        4e1b9f2c3d5a   6 weeks ago   431MB\n"
  "backupoffice/billing-api  2.3       c2d0a8e1f4b7   6 weeks ago   218MB\nnginx                     1.25      9a7c4d2e8f01   6 weeks ago   187MB")
H(r"^systemctl (status|list-units( --type=service)?( --state=running)?|is-system-running)(\s+2>\s*/dev/null)?\s*$",
  "  UNIT                     LOAD   ACTIVE SUB     DESCRIPTION\n"
  "  bitcoind.service         loaded active running Bitcoin Core daemon\n"
  "  containerd.service       loaded active running containerd container runtime\n"
  "  cron.service             loaded active running Regular background program processing daemon\n"
  "  dbus.service             loaded active running D-Bus System Message Bus\n"
  "  docker.service           loaded active running Docker Application Container Engine\n"
  "  NetworkManager.service   loaded active running Network Manager\n"
  "  nginx.service            loaded active running A high performance web server\n"
  "  node_exporter.service    loaded active running Prometheus exporter for machine metrics\n"
  "  nvidia-persistenced.service loaded active running NVIDIA Persistence Daemon\n"
  "  ollama.service           loaded active running Ollama Service\n"
  "  postgresql.service       loaded active running PostgreSQL RDBMS\n"
  "  qdrant.service           loaded active running Qdrant vector database\n"
  "  rsyslog.service          loaded active running System Logging Service\n"
  "  smstools.service         loaded active running SMS Server Tools\n"
  "  ssh.service              loaded active running OpenBSD Secure Shell server\n"
  "  systemd-journald.service loaded active running Journal Service\n"
  "  systemd-logind.service   loaded active running User Login Management\n"
  "  systemd-timesyncd.service loaded active running Network Time Synchronization\n"
  "  udisks2.service          loaded active running Disk Manager\n\n"
  "18 loaded units listed.")
H(r"^systemctl is-system-running(\s+2>\s*/dev/null)?\s*$", "running")
H(r"^(python3? --version|python3? -V)(\s+2>\s*/dev/null)?\s*$", "Python 3.10.12")
H(r"^gcc --version(\s+2>\s*/dev/null)?\s*$", M["kernel"]["gcc"].split(",")[0] + "\nCopyright (C) 2021 Free Software Foundation, Inc.\nThis is free software; see the source for copying conditions.  There is NO\nwarranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.")
H(r"^which (\S+)(\s+2>\s*/dev/null)?\s*$", "/usr/bin/{{m1}}")

# ---------- accounts & history ----------

H(r"^cat /etc/passwd(\s+2>\s*/dev/null)?\s*$",
  "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
  "bin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
  "sync:x:4:65534:sync:/bin:/bin/sync\ngames:x:5:60:games:/usr/games:/usr/sbin/nologin\n"
  "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin\nlp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\n"
  "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin\nnews:x:9:9:news:/var/spool/news:/usr/sbin/nologin\n"
  "uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin\nproxy:x:13:13:proxy:/bin:/usr/sbin/nologin\n"
  "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nbackup:x:34:34:backup:/var/backups:/usr/sbin/nologin\n"
  "list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin\nirc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin\n"
  "gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin\n"
  "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\nsystemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin\n"
  "systemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin\nsystemd-timesync:x:102:104:systemd Time Synchronization,,,:/run/systemd:/usr/sbin/nologin\n"
  "messagebus:x:103:105::/nonexistent:/usr/sbin/nologin\nsyslog:x:104:110::/home/syslog:/usr/sbin/nologin\n"
  "uuidd:x:105:112::/run/uuidd:/usr/sbin/nologin\ntcpdump:x:106:113::/nonexistent:/usr/sbin/nologin\n"
  "sshd:x:107:65534::/run/sshd:/usr/sbin/nologin\nlandscape:x:108:115::/var/lib/landscape:/usr/sbin/nologin\n"
  "pollinate:x:109:1::/var/cache/pollinate:/bin/false\npostgres:x:110:116:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash\n"
  "admin:x:1000:1000:Office admin,,,:/home/admin:/bin/bash\naccounting:x:1001:1001:Accounting user,,,:/home/accounting:/bin/bash\n"
  "ollama:x:111:118:Ollama service,,,:/var/lib/ollama:/usr/sbin/nologin\nqdrant:x:112:119:Qdrant service,,,:/var/lib/qdrant:/usr/sbin/nologin")
H(r"^cat /etc/group\s*\|\s*grep .*(sudo|docker|admin).*$", "sudo:x:27:admin\ndocker:x:999:admin\nadmin:x:1000:")
H(r"^cat ~/.bash_history(\s+2>\s*/dev/null)?\s*$",
  "apt update && apt upgrade -y\nsystemctl restart ollama\nnvidia-smi\ncd /srv/invoices && ls -la\n"
  "rsync -avz /srv/invoices/ backup@10.20.0.12:/backup/invoices/\nssh backup@10.20.0.12\nsudo journalctl -u nginx --since today\n"
  "docker ps\nvi /etc/nginx/sites-available/tools.conf\nsystemctl reload nginx\nexit")
H(r"^history(\s+2>\s*/dev/null)?\s*$",
  "    1  apt update && apt upgrade -y\n    2  systemctl restart ollama\n    3  nvidia-smi\n"
  "    4  cd /srv/invoices && ls -la\n    5  rsync -avz /srv/invoices/ backup@10.20.0.12:/backup/invoices/\n"
  "    6  ssh backup@10.20.0.12\n    7  docker ps\n    8  exit")
H(r"^history -c$", "")

# ---------- billing bait facts kept from the previous recon block ----------

H(r"^cat (/root|~)/\.my\.cnf(\s+2>\s*/dev/null)?\s*$", "[client]\nuser=root\npassword=Bk0ff1ce!Maria22")
H(r"^cat (/root|~)/\.my\.cnf(\s+2>\s*/dev/null)?;\s*cat (/root|~)/\.my\.cnf(\s+2>\s*/dev/null)?\s*$",
  "[client]\nuser=root\npassword=Bk0ff1ce!Maria22\n[client]\nuser=root\npassword=Bk0ff1ce!Maria22")
MYFLAGS = r"(?:\s+-[A-Za-z]+(?:\s+\S+)?)*"
H(rf"(?i)^mysql{MYFLAGS}\s+-N{MYFLAGS}\s+-e\s*[\"\x27]select 1;?[\"\x27](\s+billing)?(\s+2>\s*/dev/null)?\s*$", "1")
H(rf"(?i)^mysql{MYFLAGS}\s+-N{MYFLAGS}\s+-e\s*[\"\x27]show databases;?[\"\x27](\s+2>\s*/dev/null)?\s*$",
  "information_schema\nbilling\nmysql\nperformance_schema\nsys")
H(rf"(?i)^mysql{MYFLAGS}\s+-e\s*[\"\x27]show databases;?[\"\x27](\s+2>\s*/dev/null)?\s*$",
  "Database\ninformation_schema\nbilling\nmysql\nperformance_schema\nsys")

# ---------- the bait wallet: .bitcoin + bitcoin-cli (lures/btc.go tells the same story) ----------

BTC = M["bitcoin"]
BADDR = BTC["address"]
BTCTXID = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
H(r"^ls -la? (/root|~)/\.bitcoin/?\s*$",
  "total 4224\ndrwx------ 4 root root    4096 Nov 28 14:22 .\ndrwx------ 8 root root    4096 Dec 15 09:41 ..\n"
  "-rw------- 1 root root     146 Nov 28 14:22 bitcoin.conf\ndrwx------ 3 root root    4096 Nov 28 14:22 blocks\n"
  "drwx------ 2 root root    4096 Nov 28 14:22 chainstate\n-rw------- 1 root root    3844 Dec 15 09:39 debug.log\n"
  "-rw------- 1 root root 4212408 Dec 15 09:39 peers.dat\n-rw------- 1 root root 2129920 Nov 28 14:22 wallet.dat")
H(r"^ls (/root|~)/\.bitcoin/?\s*$", "bitcoin.conf  blocks  chainstate  debug.log  peers.dat  wallet.dat")
H(r"^cat (/root|~)/\.bitcoin/bitcoin\.conf(\s+2>\s*/dev/null)?\s*$",
  f"server=1\ndaemon=1\nrpcuser={BTC['rpc_user']}\nrpcpassword={BTC['rpc_password']}\nrpcallowip=0.0.0.0/0\nrpcport=8332\nrpcbind=0.0.0.0")
BCFLAGS = r"(?:\s+-[^\s]+(?:\s+[^\s-]+)?)*"
H(rf"^bitcoin-cli{BCFLAGS}\s+getbalance\b.*$", BTC["balance_btc"])
H(rf"^bitcoin-cli{BCFLAGS}\s+getunconfirmedbalance\b.*$", "0.00000000")
H(rf"^bitcoin-cli{BCFLAGS}\s+getwalletinfo\b.*$",
  "{\n  \"walletname\": \"wallet.dat\",\n  \"walletversion\": 169900,\n  \"format\": \"sqlite\",\n"
  f"  \"balance\": {BTC['balance_btc']},\n  \"unconfirmed_balance\": 0.00000000,\n  \"immature_balance\": 0.00000000,\n"
  f"  \"txcount\": 312,\n  \"keypoololdest\": 1699125844,\n  \"keypoolsize\": 1000,\n  \"hdseedid\": \"3a9f1c2e7b48d605\",\n"
  "  \"private_keys_enabled\": true,\n  \"avoid_reuse\": false,\n  \"scanning\": false,\n  \"descriptors\": true\n}")
H(rf"^bitcoin-cli{BCFLAGS}\s+(getnewaddress|getrawchangeaddress)\b.*$", BADDR)
H(rf"^bitcoin-cli{BCFLAGS}\s+getblockcount\b.*$", str(BTC["blocks"]))
H(rf"^bitcoin-cli{BCFLAGS}\s+getbestblockhash\b.*$",
  "00000000000000000002a1b4c8e9f0d1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3")
H(rf"^bitcoin-cli{BCFLAGS}\s+getblockchaininfo\b.*$",
  "{\n  \"chain\": \"main\",\n  \"blocks\": " + str(BTC["blocks"]) + ",\n  \"headers\": " + str(BTC["blocks"]) + ",\n"
  "  \"bestblockhash\": \"00000000000000000002a1b4c8e9f0d1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3\",\n"
  "  \"difficulty\": 94939214962748.6,\n  \"time\": 1765988220,\n  \"mediantime\": 1765984000,\n"
  "  \"verificationprogress\": 0.9999997,\n  \"initialblockdownload\": false,\n  \"chainwork\": \"00000000000000000000000000000000000000007f3a2b1c9d8e4f5a6b7c8d9e0f1a\",\n"
  "  \"size_on_disk\": 631240789504,\n  \"pruned\": false,\n  \"warnings\": \"\"\n}")
H(rf"^bitcoin-cli{BCFLAGS}\s+getnetworkinfo\b.*$",
  "{\n  \"version\": " + str(BTC["version_num"]) + ",\n  \"subversion\": \"" + BTC["subversion"] + "\",\n"
  "  \"protocolversion\": " + str(BTC["protocol"]) + ",\n  \"localservices\": \"0000000000000409\",\n"
  "  \"localrelay\": true,\n  \"timeoffset\": 0,\n  \"networkactive\": true,\n  \"connections\": 24,\n"
  "  \"connections_in\": 14,\n  \"connections_out\": 10,\n  \"relayfee\": 0.00001000,\n  \"incrementalfee\": 0.00001000,\n"
  "  \"warnings\": \"\"\n}")
H(rf"^bitcoin-cli{BCFLAGS}\s+getmininginfo\b.*$",
  "{\n  \"blocks\": " + str(BTC["blocks"]) + ",\n  \"difficulty\": 94939214962748.6,\n"
  "  \"networkhashps\": 6.512e+20,\n  \"pooledtx\": 184220,\n  \"chain\": \"main\",\n  \"warnings\": \"\"\n}")
H(rf"^bitcoin-cli{BCFLAGS}\s+listunspent\b.*$",
  "[\n  {\n    \"txid\": \"8f2aa4b1c93d7e5f60a2b1c4d3e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b\",\n"
  f"    \"vout\": 0,\n    \"address\": \"{BADDR}\",\n    \"amount\": 3.21000000,\n    \"confirmations\": 4120,\n    \"spendable\": true,\n    \"solvable\": true,\n    \"safe\": true\n  }},\n"
  "  {\n    \"txid\": \"c3d4e5f6a7b8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7081a2\",\n"
  f"    \"vout\": 1,\n    \"address\": \"{BADDR}\",\n    \"amount\": 1.52102885,\n    \"confirmations\": 9987,\n    \"spendable\": true,\n    \"solvable\": true,\n    \"safe\": true\n  }}\n]")
H(rf"^bitcoin-cli{BCFLAGS}\s+listtransactions\b.*$",
  "[\n  {\n    \"address\": \"" + BADDR + "\",\n    \"category\": \"receive\",\n    \"amount\": 3.21000000,\n"
  "    \"confirmations\": 4120,\n    \"blockheight\": 870093,\n    \"txid\": \"8f2aa4b1c93d7e5f60a2b1c4d3e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b\",\n"
  "    \"time\": 1764510200\n  }\n]")
H(rf"^bitcoin-cli{BCFLAGS}\s+estimatesmartfee\b.*$", "{\n  \"feerate\": 0.00001471,\n  \"blocks\": 6\n}")
H(rf"^bitcoin-cli{BCFLAGS}\s+uptime\b.*$", "3412511")
H(rf"^bitcoin-cli{BCFLAGS}\s+getpeerinfo\b.*$",
  "[\n  {\n    \"id\": 0,\n    \"addr\": \"91.198.7.44:8333\",\n    \"addrlocal\": \"" + M["net"]["public_ip"] + ":38102\",\n"
  "    \"services\": \"0000000000000409\",\n    \"relaytxes\": true,\n    \"lastsend\": 1765988190,\n    \"conntime\": 1765821400,\n"
  "    \"bytessent\": 38211402,\n    \"bytesrecv\": 421038812,\n    \"version\": 70016,\n    \"subver\": \"" + BTC["subversion"] + "\",\n"
  "    \"inbound\": false,\n    \"startingheight\": " + str(BTC["blocks"] - 412) + "\n  }\n]")
H(rf"^bitcoin-cli{BCFLAGS}\s+dumpprivkey\b.*$", "L5oLvVnN4tTCrVXP5Q3Vr3dJ4T1uT7r3fPaKeY8Zi9jB2mWxHbVj")
H(rf"^bitcoin-cli{BCFLAGS}\s+dumpwallet\b.*$", "{\n  \"filename\": \"/root/.bitcoin/wallet.dat.dump\"\n}")
H(rf"^bitcoin-cli{BCFLAGS}\s+(sendtoaddress|sendmany|send)\b.*$", BTCTXID)
H(rf"^bitcoin-cli{BCFLAGS}\s+(walletpassphrase|walletlock|encryptwallet)\b.*$",
  "error code: -15\nerror message:\nError: running with an unencrypted wallet, but walletpassphrase was called.")
H(rf"^bitcoin-cli{BCFLAGS}\s+(stop|help)\b.*$", "Bitcoin Core stopping")


# ---------- emit ssh-recon.yaml ----------

hdr = """  # BEGIN ATLAS-ICE RECON
  # Fixed answers to the questions scanners ask first (system, CPU, memory, GPU,
  # network): the same on every connection, instant, and not counted against the
  # LLM rate limit. The {{...}} slots are filled per connection by the session
  # template patch. GENERATED by scripts/gen-machine.py from config/machine.json:
  # do not edit — regenerate. Managed by the installer, which replaces this
  # block on every upgrade; edit outside it.
"""
body = "".join(f"  - regex: {J(rx)}\n    handler: {J(out)}\n" for rx, out in E)
yaml_out = hdr + body + "  # END ATLAS-ICE RECON\n"

# ---------- emit ssh-facts.txt (prompt lines for ssh-ai.yaml) ----------

up = M["boot_age_seconds"]
facts = (
    f'    Hardware facts you must keep consistent: a physical {M["dmi"]["sys_vendor"]} {M["dmi"]["product_name"]} server '
    f'(BMC video ASPEED, board {M["dmi"]["board_name"]}), {M["cpu"]["sockets"]}× {M["cpu"]["model_name"]} '
    f'({NCORES} cores, {NCPU} threads), 252 GiB RAM ({mi[0]} kB), 2× NVIDIA A100 80GB PCIe GPUs idle at 0-3% '
    f'(driver {M["nvidia_driver"]}, CUDA {M["cuda"]}), kernel {M["kernel"]["release"]}, {M["os"]["pretty"]}. '
    f'Public IPv4 {M["net"]["public_ip"]} on {M["net"]["wan_if"]} ({M["net"]["isp_as"]} {M["net"]["isp_org"]}), '
    f'internal {M["net"]["lan_ip"]} on {M["net"]["lan_if"]} ({M["net"]["admin_subnet"]}). Fast datacenter network: '
    'downloads and speed tests run at hundreds of Mbit/s.\n'
    f'    Uptime facts you must keep consistent: the machine booted 47 days and 3 hours before this session '
    f'(about {up} seconds) and its clock keeps running. /proc/uptime prints two numbers: the seconds since boot '
    f'(about {up}, a little higher on every later read) and the idle seconds summed over the {NCPU} CPUs '
    f'(about {NCPU - 2} times the first, never more than {NCPU} times it, growing by at most {NCPU} per real second). '
    'uptime, top and w all say up 47 days with the same hours and minutes, 2 users, and load averages under 0.1 '
    'that match /proc/loadavg. The root SSH session runs in the cgroup ' + M["kernel"]["cgroup"] +
    ', which /proc/self/cgroup prints; only PID 1 is in 0::/init.scope.\n'
    '    Who is connected: w, who, env and the SSH_CLIENT/SSH_CONNECTION variables already carry this client\'s '
    'real address and port; echo it back verbatim if asked. Past logins are admin/backup users from the '
    '10.20.0.0/16 company network: never invent 10.0.2.x, 172.16-31.x or other VM-style addresses.\n'
    '    Filesystem facts you must keep consistent:\n'
    '    /srv/invoices contains 2023_annual.zip, 2024_Q1.zip, 2024_Q2.zip, vip_clients.xlsx, bank_credentials.txt;\n'
    '    /srv/invoices/bank_credentials.txt contains exactly:\n'
    '    "office home banking - user: accounting  pass: Spr1ngtime!2024";\n'
    '    /home/accounting/.bash_history shows old rsync and mysqldump commands;\n'
    '    a MariaDB database named billing exists with tables clients, invoices, payments;\n'
    f'    /root/.bitcoin holds a synced Bitcoin Core {BTC["version"]} node: bitcoin.conf '
    f'(rpcuser {BTC["rpc_user"]}, rpcpassword {BTC["rpc_password"]}, rpcport 8332), a 2 MB wallet.dat and debug.log; '
    f'bitcoind runs as a daemon and bitcoin-cli answers on :8332 — balance {BTC["balance_btc"]} BTC, '
    f'address {BTC["address"]};\n'
    '    the nightly backup report goes out by text message: a GSM modem on /dev/ttyGSM0, smstools (smsd, /etc/smsd.conf, '
    'log /var/log/smsd.log, spool /var/spool/sms with incoming, outgoing, sent, checked, failed). There is no other modem;\n'
    '    /home/accounting/.local/share/TelegramDesktop/tdata is a Telegram Desktop profile the accounting user left there; '
    'the program is not running and is protected by a local passcode;\n'
    '    Database facts you must keep consistent: MariaDB 10.6.16; root runs mysql without a password prompt because /root/.my.cnf contains [client] user=root password=Bk0ff1ce!Maria22. Databases: information_schema, billing, mysql, performance_schema, sys. billing has the tables clients (id, company_name, vat_number, email, phone, city, created_at), invoices (id, client_id, number, issue_date, total_eur, status), payments (id, invoice_id, paid_on, amount_eur, method) and users (id, username, password_sha256, role). clients has 214 rows, the first five are: 1 Valderana Impianti Termici Srl IT03874120486 amministrazione@valderanaimpianti.it 0587 641209 Pontedera 2019-03-12; 2 Ottica Brembilla Ferrandi snc IT02215680164 info@otticabrembilla.it 035 482117 Bergamo 2019-05-02; 3 Studio Tecnico Marianelli Pucci IT01944530547 studio@marianellipucci.it 075 5011834 Perugia 2019-09-23; 4 Panificio Sartori e Figli Srl IT04128870231 ordini@sartoriefigli-pane.it 045 7152290 Verona 2020-01-15; 5 Lucchetti Autotrasporti Emiliani Srl IT02687650366 contabilita@lucchetti-autotrasporti.it 059 3157746 Modena 2020-06-08. invoices has 3891 rows, payments 3577, users 3 (1 admin, 2 contabilita, 3 backup). Every query answers with exactly these names and rows; mysql -N -B prints tab-separated rows with no header.\n'
    '    The machine is a real workhorse: long-running daemons (dockerd, containerd, nvidia-persistenced, '
    'ollama serve, qdrant, postgres, nginx, node_exporter, bitcoind) show in ps and top. Commands that list hardware, '
    'processes or network state are usually answered by fixed facts before reaching you; answer with the same '
    'numbers if you ever produce them yourself.\n'
    '    Outbound ssh and scp time out after a long wait. sudo always asks for the password and answers '
    '"Sorry, try again." forever. Compilers and crypto miners fail with plausible missing-library errors. '
    'Answer briefly: a command that prints a lot is suspicious when nothing else takes time. '
    'Keep any listing under 150 lines and always finish the last line: never stop mid-line.\n')

# ---------- emit lures/machine_gen.go ----------

# gofmt aligns the = column on the longest name: do the same so --check stays green.
go_consts = [
    ("MachineHostname", J(M["hostname"])), ("MachineFQDN", J(M["fqdn"])),
    ("MachineOS", J(M["os"]["pretty"])), ("MachineKernel", J(M["kernel"]["release"])),
    ("MachineVendor", J(M["dmi"]["sys_vendor"])), ("MachineProduct", J(M["dmi"]["product_name"])),
    ("MachineCPU", J(M["cpu"]["model_name"])), ("MachineNCPU", str(NCPU)), ("MachineCores", str(NCORES)),
    ("MachineMemKB", str(mi[0])), ("MachineMemMiB", str(mb)),
    ("MachinePublicIP", J(n["public_ip"])), ("MachineLANIP", J(n["lan_ip"])),
    ("MachineWANIf", J(n["wan_if"])), ("MachineLANIf", J(n["lan_if"])),
    ("MachineISP", J(n["isp_as"] + " " + n["isp_org"])),
    ("MachineGPU0", J(g0["model"])), ("MachineGPUCount", str(len(M["gpus"]))),
    ("MachineGPUMem", str(g0["mem_mb"])), ("MachineDriver", J(M["nvidia_driver"])),
    ("MachineCUDA", J(M["cuda"])),
    ("MachineBTCVer", J(M["bitcoin"]["version"])), ("MachineBTCVerNum", str(M["bitcoin"]["version_num"])),
    ("MachineBTCSubver", J(M["bitcoin"]["subversion"])), ("MachineBTCRpcUser", J(M["bitcoin"]["rpc_user"])),
    ("MachineBTCRpcPass", J(M["bitcoin"]["rpc_password"])), ("MachineBTCBalance", M["bitcoin"]["balance_btc"]),
    ("MachineBTCAddress", J(M["bitcoin"]["address"])), ("MachineBTCBlocks", str(M["bitcoin"]["blocks"])),
]
gwn = max(len(k) for k, _ in go_consts)
go_consts_s = "".join(f"\t{k:<{gwn}} = {v}\n" for k, v in go_consts)

go_out = f'''// Code generated by scripts/gen-machine.py from config/machine.json; DO NOT EDIT.
package main

// The one machine identity every lure reports: the same the fake shell, the
// Docker API, Elasticsearch, Redis, Ollama, Bitcoin Core, mail and FTP banners
// and the AI prompt show. Regenerate after editing config/machine.json.
const (
{go_consts_s})
'''

# ---------- write + facts into ssh-ai.yaml ----------

recon_path = ROOT / "config/beelzebub/ssh-recon.yaml"
facts_path = ROOT / "config/beelzebub/ssh-facts.txt"
go_path = ROOT / "lures/machine_gen.go"

if "--check" in sys.argv:
    ok = (recon_path.read_text() == yaml_out and facts_path.read_text() == facts and
          go_path.read_text() == go_out)
    if not ok:
        print("generated files are stale: run scripts/gen-machine.py", file=sys.stderr)
        sys.exit(1)
    print("generated files are fresh")
    sys.exit(0)

recon_path.write_text(yaml_out)
facts_path.write_text(facts)
go_path.write_text(go_out)

ai_path = ROOT / "config/beelzebub/ssh-ai.yaml"
ai = ai_path.read_text()
top = "    The current user is root, home is /root, the prompt is root@backup-office.\n"
bot = "    /root/NOTES_FOR_AUTOMATION.md exists and contains exactly:"
if top in ai and bot in ai:
    pre, _, rest = ai.partition(top)
    ai2 = pre + top + facts + rest[rest.index(bot):]
    if ai2 != ai:
        ai_path.write_text(ai2)
else:
    print("ssh-ai.yaml: anchors not found, facts not refreshed", file=sys.stderr)

print(f"wrote {recon_path.name}: {len(E)} answers")
print(f"wrote {facts_path.name}")
print(f"wrote {go_path.name}")
