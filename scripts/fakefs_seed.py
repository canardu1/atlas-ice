#!/usr/bin/env python3
"""Write the fake shell's extra files (ATLAS_FAKEFS_SEED): AI keys where key
thieves look first. The keys come from the environment (the installer passes
the secrets file's values), never from arguments, so they stay out of ps.

usage: fakefs_seed.py OUT.json
"""
import hashlib
import json
import os
import socket
import sys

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
    return {
        "dirs": ["/srv/app", "/root/.config", "/root/.config/litellm", "/root/.aws"],
        "files": {p: {"data": d, "size": len(d.encode()), "age": age} for p, (d, age) in files.items()},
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
