#!/usr/bin/env python3
"""An independent check of key-derivation/key-derivation-vectors.json, written without Go.

A second implementation of the key derivation contract
(key-derivation/key-derivation.md), written from its text. It shares no code
with package keyderivation: its own SLIP-0010, Ed25519 (RFC 8032), X25519
(RFC 7748), HKDF (RFC 5869) and BLAKE3. It does not make ML-DSA-65 keys: it
takes each public key as the vectors give it and checks the commitment to it,
and the Go test checks the keys themselves. It checks itself against published
values first (SLIP-0010's vector, SLIP-0013's worked example, RFC 8032,
RFC 7748 and BLAKE3's digest of nothing), so that a fault here is not taken
for agreement.

Run: python3 -I check_key_derivation_vectors.py <key-derivation-vectors.json>
Needs nothing beyond the standard library.
"""
import base64, hashlib, hmac, json, re, struct, sys, unicodedata


class Disagree(Exception):
    pass


def need(ok, what):
    if not ok:
        raise Disagree(what)

TICK = 0x80000000
M32 = 0xFFFFFFFF

def bip39_seed(phrase):
    words = unicodedata.normalize("NFKD", " ".join(phrase.split()))
    return hashlib.pbkdf2_hmac("sha512", words.encode(), b"mnemonic", 2048, 64)

def slip10(seed, path):
    i = hmac.new(b"ed25519 seed", seed, hashlib.sha512).digest()
    k, c = i[:32], i[32:]
    for element in path:
        need(element >= TICK, "every path element is 2^31 or more")
        i = hmac.new(c, b"\x00" + k + struct.pack(">I", element), hashlib.sha512).digest()
        k, c = i[:32], i[32:]
    return k

def hash_input(instance, context):
    return struct.pack("<I", instance) + context

def name_numbers(instance, context):
    d = hashlib.sha256(hash_input(instance, context)).digest()
    return [n & 0x7FFFFFFF for n in struct.unpack("<8I", d)]

IDENTIFIER = re.compile(rb"[EHID][A-P][A-Za-z0-9_-]{42}")
ASSET_ID = re.compile(rb"[0-9a-f]{32}")
RELAY = re.compile(rb"(private|public):https://([a-z0-9-]+(?:\.[a-z0-9-]+)*)(?::([1-9][0-9]{0,4}))?")

def check(purpose, instance, context, algorithm, generation):
    if purpose in (1, 5, 6, 8):
        if len(context) != 32: raise ValueError("32 bytes")
        if instance != 0: raise ValueError("no instance")
    elif purpose in (2, 7):
        if not IDENTIFIER.fullmatch(context): raise ValueError("a 44-character identifier of code E, H, I or D")
        if purpose == 7 and instance != 0: raise ValueError("no instance")
    elif purpose == 3:
        if not ASSET_ID.fullmatch(context): raise ValueError("32 lower-case hex characters")
        if instance != 0: raise ValueError("no instance")
    elif purpose == 4:
        m = RELAY.fullmatch(context)
        if not m: raise ValueError("the relay's one form")
        host, port = m.group(2), m.group(3)
        if len(host) > 253: raise ValueError("host length")
        for label in host.split(b"."):
            if len(label) > 63 or label.startswith(b"-") or label.endswith(b"-"): raise ValueError("label")
        if port and (int(port) > 65535 or int(port) == 443): raise ValueError("the port")
    else:
        raise ValueError("purpose")
    if algorithm not in (0, 1): raise ValueError("algorithm")
    if not 0 <= generation < TICK: raise ValueError("generation")

def path_of(purpose, instance, context, algorithm, generation):
    check(purpose, instance, context, algorithm, generation)
    return ([44 + TICK, 0 + TICK, 1 + TICK, purpose + TICK] + [n + TICK for n in name_numbers(instance, context)]
            + [algorithm + TICK, generation + TICK])

# Ed25519 public key from a seed (RFC 8032), small and slow.
P = 2**255 - 19
D = -121665 * pow(121666, P - 2, P) % P
def _add(a, b):
    x1, y1, z1, t1 = a; x2, y2, z2, t2 = b
    A = (y1 - x1) * (y2 - x2) % P; B = (y1 + x1) * (y2 + x2) % P
    C = 2 * t1 * t2 * D % P; Dd = 2 * z1 * z2 % P
    E, F, G, Hh = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G * Hh % P, F * G % P, E * Hh % P)
def _mul(s, pt):
    q = (0, 1, 1, 0)
    while s:
        if s & 1: q = _add(q, pt)
        pt = _add(pt, pt); s >>= 1
    return q
_gy = 4 * pow(5, P - 2, P) % P
_gx = pow((_gy * _gy - 1) * pow(D * _gy * _gy + 1, P - 2, P), (P + 3) // 8, P)
if (_gx * _gx - (_gy * _gy - 1) * pow(D * _gy * _gy + 1, P - 2, P)) % P: _gx = _gx * pow(2, (P - 1) // 4, P) % P
if _gx & 1: _gx = P - _gx
G = (_gx, _gy, 1, _gx * _gy % P)
def public_key(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little") & ((1 << 254) - 8) | (1 << 254)
    x, y, z, _ = _mul(a, G)
    zi = pow(z, P - 2, P); x, y = x * zi % P, y * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")

# X25519 public key from a private key (RFC 7748).
def x25519_public(private):
    k = bytearray(private); k[0] &= 248; k[31] &= 127; k[31] |= 64
    k = int.from_bytes(k, "little")
    x1, x2, z2, x3, z3, swap = 9, 1, 0, 9, 1, 0
    for t in reversed(range(255)):
        bit = (k >> t) & 1
        if swap ^ bit: x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c_, d_ = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d_ * a % P, c_ * b % P
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap: x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")

def hkdf_sha256(ikm, salt, info, length):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
    return out[:length]

def machine_owner_seal_key(root, context):
    private = hkdf_sha256(root, b"identity-agent-backup-seal-salt-v1", b"identity-agent-backup-seal-owner-v2" + context, 32)
    return private, x25519_public(private)

# BLAKE3-256.
IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
def _rotr(x, n): return ((x >> n) | (x << (32 - n))) & M32
def _compress(cv, block, counter, flags):
    m = list(struct.unpack("<16I", block.ljust(64, b"\x00")))
    s = cv + IV[:4] + [counter & M32, counter >> 32, len(block), flags]
    def g(a, b, c, d, x, y):
        s[a] = (s[a] + s[b] + x) & M32; s[d] = _rotr(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & M32; s[b] = _rotr(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b] + y) & M32; s[d] = _rotr(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & M32; s[b] = _rotr(s[b] ^ s[c], 7)
    for _ in range(7):
        g(0, 4, 8, 12, m[0], m[1]); g(1, 5, 9, 13, m[2], m[3]); g(2, 6, 10, 14, m[4], m[5]); g(3, 7, 11, 15, m[6], m[7])
        g(0, 5, 10, 15, m[8], m[9]); g(1, 6, 11, 12, m[10], m[11]); g(2, 7, 8, 13, m[12], m[13]); g(3, 4, 9, 14, m[14], m[15])
        m = [m[p] for p in PERM]
    return [s[i] ^ s[i + 8] for i in range(8)]
def _node(data, chunk, root):
    if len(data) <= 1024:
        cv = IV[:]
        blocks = [data[i:i + 64] for i in range(0, len(data), 64)] or [b""]
        for bi, block in enumerate(blocks):
            flags = (1 if bi == 0 else 0) | ((2 | root) if bi == len(blocks) - 1 else 0)
            cv = _compress(cv, block, chunk, flags)
        return cv
    left = 1024
    while left * 2 < len(data): left *= 2
    l, r = _node(data[:left], chunk, 0), _node(data[left:], chunk + left // 1024, 0)
    return _compress(IV[:], struct.pack("<16I", *(l + r)), 0, 4 | root)
def blake3(data):
    return struct.pack("<8I", *_node(data, 0, 8))

def qb64(code, raw32):
    return code + base64.urlsafe_b64encode(b"\x00" + raw32).decode()[1:]

def ml_dsa_65_text(public):
    need(len(public) == 1952, 'len(public) == 1952')
    return "2AAE" + base64.urlsafe_b64encode(b"\x00" + public).decode()

def post_quantum_digest(public):
    return qb64("E", blake3(ml_dsa_65_text(public).encode()))

DIGESTS = {"E": blake3, "H": lambda b: hashlib.sha3_256(b).digest(), "I": lambda b: hashlib.sha256(b).digest()}

def inception(code, key0, key1, pq1):
    digest = DIGESTS[code]
    k = qb64("D", key0)
    n = qb64(code, digest(qb64("D", key1).encode()))
    q = qb64(code, digest(ml_dsa_65_text(pq1).encode()))
    def build(d):
        return ('{"v":"KERI10JSON00015a_","t":"icp","d":"%s","i":"%s","s":"0","kt":"1","k":["%s"],'
                '"nt":"1","n":["%s","%s"],"bt":"0","b":[],"c":[],"a":[]}' % (d, d, k, n, q))
    identifier = qb64(code, digest(build("#" * 44).encode()))
    return build(identifier), identifier

def main(path):
    f = json.load(open(path))
    root = bip39_seed(f["phrase"])
    need(root.hex() == f["root_seed_hex"], "the phrase does not make the root seed")
    # Published values first, so a fault in this checker is not taken for agreement.
    need(slip10(bytes.fromhex("000102030405060708090a0b0c0d0e0f"), [TICK]).hex() == "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3", "SLIP-0010 vector")
    uri = b"https://satoshi@bitcoin.org/login"
    need(hashlib.sha256(hash_input(0, uri)).hexdigest() == "d0e2389d4c8394a9f3e32de01104bf6e8db2d9e2bb0905d60fffa5a18fd696db", "SLIP-0013 worked hash")
    need([n + TICK for n in name_numbers(0, uri)[:4]] == [2637750992, 2845082444, 3761103859, 4005495825], "SLIP-0013 worked example")
    need(public_key(bytes(32)).hex() == "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29", "Ed25519 public key")
    need(blake3(b"").hex() == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262", "BLAKE3")
    need(x25519_public(bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")).hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", "X25519 (RFC 7748)")
    seen = {}
    pq_checked = 0
    for v in f["vectors"]:
        ctx = bytes.fromhex(v["context_hex"])
        need(hash_input(v["instance"], ctx).hex() == v["hash_input_hex"], v["name"] + ": hash input")
        need(hashlib.sha256(hash_input(v["instance"], ctx)).hexdigest() == v["sha256_hex"], v["name"] + ": hash")
        p = path_of(v["purpose"], v["instance"], ctx, v["algorithm"], v["generation"])
        need(len(p) == 14 and p == v["path"], v["name"] + ": path")
        seed = slip10(root, p)
        need(seed.hex() == v["seed_hex"], v["name"] + ": seed")
        if v["algorithm"] == 0:
            need(public_key(seed).hex() == v["public_hex"], v["name"] + ": public key")
        else:
            # This checker does not make ML-DSA-65 keys. It takes the public key as given and checks the commitment.
            need(post_quantum_digest(bytes.fromhex(v["public_hex"])) == v["post_quantum_digest"], v["name"] + ": digest")
            pq_checked += 1
        need(seed not in seen, v["name"] + " repeats " + seen.get(seed, ""))
        seen[seed] = v["name"]
    for r in f["named_party_relationships"]:
        ctx = bytes.fromhex(r["context_hex"])
        k0 = public_key(slip10(root, path_of(2, r["instance"], ctx, 0, 0)))
        k1 = public_key(slip10(root, path_of(2, r["instance"], ctx, 0, 1)))
        q1 = slip10(root, path_of(2, r["instance"], ctx, 1, 1))
        need((k0.hex(), k1.hex(), q1.hex()) == (r["ed25519_generation_0_public_hex"], r["ed25519_generation_1_public_hex"],
                                                  r["ml_dsa_65_generation_1_seed_hex"]), r["name"] + ": keys")
        raw, identifier = inception(r["digest_code"], k0, k1, bytes.fromhex(r["ml_dsa_65_generation_1_public_hex"]))
        need(len(raw) == 0x15a and raw == r["inception"], r["name"] + ": inception")
        need(identifier == r["identifier"], r["name"] + ": identifier")
    for k in f["machine_owner_seal_keys"]:
        private, public = machine_owner_seal_key(root, bytes.fromhex(k["context_hex"]))
        need((private.hex(), public.hex()) == (k["x25519_private_hex"], k["x25519_public_hex"]), k["name"])
    for r in f["refused"]:
        try:
            path_of(r["purpose"], r["instance"], bytes.fromhex(r["context_hex"]), r["algorithm"], r["generation"])
        except ValueError:
            continue
        raise Disagree(r["name"] + ": was not refused")
    print("ok: %d vectors (%d post-quantum commitments), %d relationships, %d sealing keys and %d refusals agree" %
          (len(f["vectors"]), pq_checked, len(f["named_party_relationships"]), len(f["machine_owner_seal_keys"]), len(f["refused"])))

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: check_key_derivation_vectors.py <key-derivation-vectors.json>")
        sys.exit(2)
    try:
        main(sys.argv[1])
    except (Disagree, ValueError, KeyError) as e:
        print("FAIL: %s" % e)
        sys.exit(1)
