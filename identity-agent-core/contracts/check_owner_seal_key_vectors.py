#!/usr/bin/env python3
"""An independent check of seal-owner-vectors.json, written without Go.

The key an owner opens one owned Identity Agent's backups with, by the earlier
scheme (an owner identity made since has its key from 32 random bytes, checked
by check_key_derivation_vectors.py): HKDF-SHA256
over the BIP39 seed, with the vectors' salt, and as info the vectors' label
followed by the owner identity's derivation index in four bytes, big endian;
the 32 bytes are an X25519 private key (RFC 7748). The BIP39 seed is rebuilt
from the mnemonic (PBKDF2-HMAC-SHA512, 2048 rounds, salt "mnemonic"), and the
seed's own key (label identity-agent-backup-seal-v1, no index) is rebuilt to
show no owner key equals it.

Run: python3 -I check_owner_seal_key_vectors.py <seal-owner-vectors.json>
Needs nothing beyond the standard library.
"""
import hashlib
import hmac
import json
import sys

P = 2**255 - 19
A24 = 121665


def fail(msg):
    print("FAIL: " + msg)
    sys.exit(1)


def same(what, got, want):
    if got != want:
        fail("%s: got %s, want %s" % (what, got, want))


def hkdf(ikm, salt, info, n):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, i = b"", b"", 1
    while len(out) < n:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:n]


def x25519(k, u):
    # RFC 7748 section 5: clamp the scalar, mask the u-coordinate, Montgomery ladder.
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(k, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


BASE = (9).to_bytes(32, "little")


def main():
    v = json.load(open(sys.argv[1], encoding="utf-8"))
    seed = hashlib.pbkdf2_hmac("sha512", v["mnemonic"].encode("utf-8"), b"mnemonic", 2048)
    same("bip39 seed", seed.hex(), v["bip39_seed_hex"])
    salt = v["salt"].encode("ascii")
    base, bound = v["index_base"], v["index_range"]
    own = x25519(hkdf(seed, salt, b"identity-agent-backup-seal-v1", 32), BASE)
    same("own public key", own.hex(), v["own_public_hex"])
    seen = set()
    for k in v["owner_keys"]:
        idx = k["index"]
        if not base <= idx < base + bound:
            fail("index %d is outside the indexes of the earlier scheme" % idx)
        priv = hkdf(seed, salt, v["info"].encode("ascii") + idx.to_bytes(4, "big"), 32)
        same("private key at %d" % idx, priv.hex(), k["private_hex"])
        pub = x25519(priv, BASE)
        same("public key at %d" % idx, pub.hex(), k["public_hex"])
        if pub == own or pub in seen:
            fail("the key at %d is not a key of its own" % idx)
        seen.add(pub)
    for idx in v["refused_indexes"]:
        if base <= idx < base + bound:
            fail("index %d is listed as refused but is in the range" % idx)
    print("ok: %d owner keys" % len(v["owner_keys"]))


if __name__ == "__main__":
    main()
