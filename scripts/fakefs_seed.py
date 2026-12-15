#!/usr/bin/env python3
"""Write the fake shell's extra files (ATLAS_FAKEFS_SEED): AI keys where key
thieves look first. The keys come from the environment (the installer passes
the secrets file's values), never from arguments, so they stay out of ps.

usage: fakefs_seed.py OUT.json
"""
import json
import os
import sys

DAY = 86400


def keys():
    k = {n: os.environ.get(n, "").strip() for n in ("BAIT_AI_KEY", "BAIT_ANTHROPIC_KEY", "BAIT_DEEPSEEK_KEY", "BAIT_HF_TOKEN")}
    return k


def env_file(k):
    lines = ["# billing app - production", "NODE_ENV=production", "APP_URL=https://billing.backup-office.local",
             "DATABASE_URL=mysql://billing:R3st0rePr0d!@127.0.0.1:3306/billing"]
    if k["BAIT_AI_KEY"]:
        lines += ["OPENAI_API_KEY=" + k["BAIT_AI_KEY"], "OPENAI_MODEL=gpt-4o-mini"]
    if k["BAIT_ANTHROPIC_KEY"]:
        lines.append("ANTHROPIC_API_KEY=" + k["BAIT_ANTHROPIC_KEY"])
    if k["BAIT_DEEPSEEK_KEY"]:
        lines.append("DEEPSEEK_API_KEY=" + k["BAIT_DEEPSEEK_KEY"])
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
    return {
        "dirs": ["/srv/app", "/root/.config", "/root/.config/litellm"],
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
