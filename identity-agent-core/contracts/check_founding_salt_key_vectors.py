#!/usr/bin/env python3
"""An independent check of founding-salt-key-vectors.json, written without Go.

How the keys of an identity founded by an exchange come from the root seed and
its founding salt (ADR-087 Amendment 1 item 4), rebuilt from
contracts/founding/founding-exchange.md: SLIP-0010 Ed25519 to each path, every
step hardened; HMAC-SHA-256 keyed by the salt over each child seed; the
classical public key and the founding's next-key digest. The post-quantum keys
are checked to their salted seeds: ML-DSA-65 key generation is not rebuilt here.

Its Ed25519 arithmetic and Blake3 come from check_founding_exchange_vectors.py
and check_ai_agent_vectors.py, imported rather than copied.

Run: python3 -I check_founding_salt_key_vectors.py <founding-salt-key-vectors.json>
Needs the blake3 module (pip install blake3).
"""
import hashlib
import hmac
import importlib.util
import json
import os
import sys

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("exchange", os.path.join(here, "check_founding_exchange_vectors.py"))
exchange = importlib.util.module_from_spec(spec)
spec.loader.exec_module(exchange)
base = exchange.base


def slip10(seed, path):
    if not path.startswith("m/"):
        raise ValueError(path)
    i = hmac.new(b"ed25519 seed", seed, hashlib.sha512).digest()
    key, chain = i[:32], i[32:]
    for step in path[2:].split("/"):
        if not step.endswith("'"):
            raise ValueError("every step is hardened: %s" % path)
        n = int(step[:-1]) | 0x80000000
        i = hmac.new(chain, b"\x00" + key + n.to_bytes(4, "big"), hashlib.sha512).digest()
        key, chain = i[:32], i[32:]
    return key


def main():
    v = json.load(open(sys.argv[1], encoding="utf-8"))
    seed = bytes.fromhex(v["bip39_seed_hex"])
    salt = bytes.fromhex(v["salt_hex"])
    r = v["derivation_index"]
    if len(salt) != 32:
        base.fail("a founding salt is 32 bytes")
    keys = {}
    for k in v["keys"]:
        want = "m/44'/0'/0'/%d'/%d'" % (r, k["generation"])
        base.same("classical %d path" % k["generation"], k["path"], want)
        child = slip10(seed, want)
        base.same("classical %d child seed" % k["generation"], child.hex(), k["child_seed_hex"])
        salted = hmac.new(salt, child, hashlib.sha256).digest()
        base.same("classical %d salted seed" % k["generation"], salted.hex(), k["seed_hex"])
        qb64 = "D" + base.b64url(b"\x00" + exchange.public_key(salted))[1:]
        base.same("classical %d key" % k["generation"], qb64, k["public_key_qb64"])
        keys[k["generation"]] = qb64
    for p in v["post_quantum"]:
        want = "m/44'/0'/0'/%d'/%d'" % (r, 7000001 + p["generation"])
        base.same("post-quantum %d path" % p["generation"], p["path"], want)
        child = slip10(seed, want)
        base.same("post-quantum %d child seed" % p["generation"], child.hex(), p["child_seed_hex"])
        salted = hmac.new(salt, child, hashlib.sha256).digest()
        base.same("post-quantum %d salted seed" % p["generation"], salted.hex(), p["seed_hex"])
    base.same("the founding's next-key commitment", v["founding_next"],
              [base.digest(keys[1].encode()), v["post_quantum"][0]["digest"]])
    if base.failures:
        sys.exit(1)
    print("founding salt key vectors: %d classical and %d post-quantum keys agree" % (len(v["keys"]), len(v["post_quantum"])))


if __name__ == "__main__":
    main()
