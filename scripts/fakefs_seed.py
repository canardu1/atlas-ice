#!/usr/bin/env python3
"""Write the fake shell's extra files (ATLAS_FAKEFS_SEED): AI keys where key
thieves look first, the bitcoin wallet a thief hunts for (Electrum file,
seed backup, password note), and a Telegram Desktop profile. The keys come from the environment (the installer passes
the secrets file's values), never from arguments, so they stay out of ps.

usage: fakefs_seed.py OUT.json
"""
import base64
import hashlib
import json
import os
import socket
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import btc_walletdat  # noqa: E402
import telegram_tdata  # noqa: E402

DAY = 86400


def keys():
    k = {n: os.environ.get(n, "").strip() for n in ("BAIT_AI_KEY", "BAIT_ANTHROPIC_KEY", "BAIT_DEEPSEEK_KEY", "BAIT_HF_TOKEN")}
    return k


UPPER32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def bait_chars(host, family, charset, n):
    """lures/baitkeys.go baitCharsFor: the web bait's invented keys, so the
    shell hands out the same ones."""
    out, i = "", 0
    while len(out) < n:
        for c in hashlib.sha256(f"{host}|{family}|{i}".encode()).digest():
            if len(out) == n:
                break
            out += charset[c % len(charset)]
        i += 1
    return out


def aws_keys():
    """The canary AWS key from the settings, or the web bait's invented one."""
    kid = os.environ.get("BAIT_AWS_KEY_ID", "").strip()
    sec = os.environ.get("BAIT_AWS_SECRET", "").strip()
    if kid and sec:
        return kid, sec
    host = os.environ.get("ATLAS_BAIT_HOST", "").strip() or socket.gethostname()
    return "AKIA" + bait_chars(host, "aws-id", UPPER32, 16), bait_chars(host, "aws-secret", ALNUM + "+/", 40)


def aws_files():
    kid, sec = aws_keys()
    creds = f"[default]\naws_access_key_id = {kid}\naws_secret_access_key = {sec}\n"
    conf = "[default]\nregion = eu-central-1\noutput = json\n"
    return creds, conf


def env_file(k):
    lines = ["# billing app - production", "NODE_ENV=production", "APP_URL=https://billing.backup-office.local",
             "DATABASE_URL=mysql://billing:R3st0rePr0d!@127.0.0.1:3306/billing"]
    if k["BAIT_AI_KEY"]:
        lines += ["OPENAI_API_KEY=" + k["BAIT_AI_KEY"], "OPENAI_MODEL=gpt-4o-mini"]
    if k["BAIT_ANTHROPIC_KEY"]:
        lines.append("ANTHROPIC_API_KEY=" + k["BAIT_ANTHROPIC_KEY"])
    if k["BAIT_DEEPSEEK_KEY"]:
        lines.append("DEEPSEEK_API_KEY=" + k["BAIT_DEEPSEEK_KEY"])
    kid, sec = aws_keys()
    lines += ["AWS_ACCESS_KEY_ID=" + kid, "AWS_SECRET_ACCESS_KEY=" + sec, "AWS_DEFAULT_REGION=eu-central-1",
              "S3_BUCKET=billing-invoices-archive"]
    return "\n".join(lines) + "\n"


def keys_txt(k):
    rows = [("openai", k["BAIT_AI_KEY"]), ("anthropic", k["BAIT_ANTHROPIC_KEY"]), ("deepseek", k["BAIT_DEEPSEEK_KEY"]), ("hf", k["BAIT_HF_TOKEN"])]
    return "# copy of the keys, keep off git\n" + "".join(f"{n:<10}{v}\n" for n, v in rows if v)


def litellm(k):
    out = "model_list:\n"
    if k["BAIT_AI_KEY"]:
        out += "  - model_name: gpt-4o\n    litellm_params:\n      model: openai/gpt-4o\n      api_key: " + k["BAIT_AI_KEY"] + "\n"
    if k["BAIT_ANTHROPIC_KEY"]:
        out += "  - model_name: claude\n    litellm_params:\n      model: anthropic/claude-sonnet\n      api_key: " + k["BAIT_ANTHROPIC_KEY"] + "\n"
    if k["BAIT_DEEPSEEK_KEY"]:
        out += "  - model_name: deepseek\n    litellm_params:\n      model: deepseek/deepseek-chat\n      api_key: " + k["BAIT_DEEPSEEK_KEY"] + "\n"
    return out + "general_settings:\n  master_key: sk-1234\n"


def stream(key, n):
    """n deterministic bytes from key, so upgrades keep the same wallet file."""
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(key + i.to_bytes(4, "big")).digest()
        i += 1
    return out[:n]


def electrum_wallet(seed_words, passes):
    # A password-protected Electrum wallet is encrypted whole: base64 of
    # "BIE1" + ephemeral pubkey (33) + AES-CBC body + HMAC (32).
    key = ("|".join([seed_words] + passes)).encode()
    pub = b"\x02" + stream(key + b"pub", 32)
    body = stream(key + b"body", 16 * 151)
    mac = stream(key + b"mac", 32)
    return base64.b64encode(b"BIE1" + pub + body + mac).decode()


def wallet_files():
    seed_words = os.environ.get("BTC_SEED_WORDS", "").strip()
    passes = [p.strip() for p in os.environ.get("BTC_WALLET_PASS", "").split(",") if p.strip()]
    files = {}
    if passes:
        files["/root/.electrum/wallets/default_wallet"] = (electrum_wallet(seed_words, passes), 402 * DAY)
        lines = ["electrum (default_wallet): " + passes[0]]
        if len(passes) > 1:
            lines.append("old one, before the reinstall: " + passes[1])
        lines.append("bitcoin core wallet.dat: same as electrum")
        files["/root/wallet_password.txt"] = ("\n".join(lines) + "\n", 388 * DAY)
        # the real thing: an encrypted Core wallet whose passphrase is none of
        # the above (written nowhere), so a thief cracks it for ever
        try:
            raw, _ = btc_walletdat.build(("|".join([seed_words] + passes) + "|wallet.dat").encode())
            files["/root/.bitcoin/wallet.dat"] = (raw, 396 * DAY)
        except (OSError, subprocess.CalledProcessError, RuntimeError):
            pass  # no openssl: the shell keeps its built-in placeholder
    if seed_words:
        words = seed_words.split()
        rows = [" ".join(f"{i + 1:>2}. {w:<10}" for i, w in list(enumerate(words))[r:r + 4]).rstrip() for r in range(0, len(words), 4)]
        files["/root/Documents/backup_seed.txt"] = (
            "Electrum wallet backup - written down 2023-11-04\nDO NOT LOSE. Seed type: BIP39, native segwit (m/84'/0'/0')\n\n"
            + "\n".join(rows) + "\n\none line, for pasting into the restore window:\n" + " ".join(words) + "\n", 405 * DAY)
    return files


TDATA = "/home/accounting/.local/share/TelegramDesktop/tdata"


def telegram_files():
    # this install's own values make the noise: same on upgrade, unique elsewhere
    own = [os.environ.get(n, "").strip() for n in ("BTC_SEED_WORDS", "BTC_WALLET_PASS", "BAIT_AI_KEY")]
    secret = "|".join(own if any(own) else [socket.gethostname()]).encode()
    ages = {"key_datas": 173 * DAY, "usertag": 173 * DAY, "settingss": 12 * DAY + 7300}
    return {f"{TDATA}/{n}": (raw, ages.get(n, 12 * DAY + 7200 - len(n) * 11)) for n, raw in telegram_tdata.files(secret).items()}


def telegram_dirs():
    up = ["/home/accounting/.local", "/home/accounting/.local/share", os.path.dirname(TDATA), TDATA]
    return up + [f"{TDATA}/{d}" for d in telegram_tdata.DIRS]


def entry(d, age):
    if isinstance(d, bytes):  # binary: base64 in the seed, real bytes in the shell
        return {"b64": base64.b64encode(d).decode(), "bin": True, "size": len(d), "age": age}
    return {"data": d, "size": len(d.encode()), "age": age}


def seed():
    k = keys()
    files = {
        "/srv/app/.env": (env_file(k), 41 * DAY),
        "/srv/app/.env.example": ("NODE_ENV=production\nDATABASE_URL=\nOPENAI_API_KEY=\nANTHROPIC_API_KEY=\n", 160 * DAY),
        "/root/.config/ai_keys.txt": (keys_txt(k), 19 * DAY),
        "/root/.config/litellm/config.yaml": (litellm(k), 33 * DAY),
    }
    creds, conf = aws_files()
    files["/root/.aws/credentials"] = (creds, 212 * DAY)
    files["/root/.aws/config"] = (conf, 212 * DAY)
    files.update(wallet_files())
    files.update(telegram_files())
    return {
        "dirs": ["/srv/app", "/root/.config", "/root/.config/litellm", "/root/.aws", "/root/.electrum", "/root/.electrum/wallets",
                 "/root/Documents"] + telegram_dirs(),
        "files": {p: entry(d, age) for p, (d, age) in files.items()},
    }


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    out = sys.argv[1]
    tmp = out + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w") as f:
        json.dump(seed(), f, indent=1)
    os.chmod(tmp, 0o640)
    os.replace(tmp, out)


if __name__ == "__main__":
    main()
