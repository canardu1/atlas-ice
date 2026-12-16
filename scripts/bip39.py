#!/usr/bin/env python3
"""Print a fresh 24-word BIP39 mnemonic for the bitcoin bait files.

usage: bip39.py WORDLIST   (the BIP39 English list, 2048 words, one a line)

The words name no real funds: the decoy's wallet files are built around
them, so a thief who restores the seed finds an empty wallet.
"""
import hashlib
import os
import sys


def load(path):
    with open(path, encoding="utf-8") as f:
        words = [w.strip() for w in f if w.strip()]
    if len(words) != 2048 or len(set(words)) != 2048:
        raise ValueError(f"{path}: not a 2048-word BIP39 list")
    return words


def from_entropy(ent, wl):
    if len(ent) not in (16, 20, 24, 28, 32):
        raise ValueError("entropy must be 128-256 bits")
    cs_bits = len(ent) * 8 // 32
    bits = f"{int.from_bytes(ent, 'big'):0{len(ent) * 8}b}" + f"{hashlib.sha256(ent).digest()[0]:08b}"[:cs_bits]
    return " ".join(wl[int(bits[i:i + 11], 2)] for i in range(0, len(bits), 11))


def generate(wl):
    return from_entropy(os.urandom(32), wl)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    try:
        wl = load(sys.argv[1])
    except (OSError, ValueError) as e:
        sys.exit(f"bip39: {e}")
    print(generate(wl))


if __name__ == "__main__":
    main()
