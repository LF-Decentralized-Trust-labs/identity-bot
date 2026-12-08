#!/usr/bin/env python3
"""An independent check of owners-rotation-vectors.json, written without Go.

How an organisation's owners change its keys is rebuilt here from
contracts/owned/owners-rotation.md: how an event and its attached indexed
signatures are read, where each signature counts (its index in the event's own
keys, its ondex in the next digests of the establishment event before), which
digest a key opens, how a threshold is met (a count, a list of weights, one
clause or several, a weight over a group of places), and which logs a verifier
accepts. Each case's signatures are also checked against the places the file
says each owner signed at, and against the published seeds.

The Ed25519 arithmetic, the qb64 reader and the Blake3 digest are the ones
check_ai_agent_vectors.py already holds; how an event's digest is checked is
check_owned_vectors.py's. Both are imported rather than copied.

Run: python3 -I check_owners_rotation_vectors.py <owners-rotation-vectors.json>
Needs the blake3 module (pip install blake3), which those files import.
"""
import hashlib
import importlib.util
import json
import os
import re
import sys
from fractions import Fraction

here = os.path.dirname(os.path.abspath(__file__))


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(here, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


base = _load("agent_vectors", "check_ai_agent_vectors.py")
owned = _load("owned_vectors", "check_owned_vectors.py")

B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
VERSION = re.compile(r'^\{"v":"KERI10JSON([0-9a-f]{6})_"')
COUNTER = re.compile(r"^-A([A-Za-z0-9_-]{2})")
# Indexed Ed25519 signatures: code, characters of index, of ondex, whole size,
# and whether the key opens a digest of the event before.
CODES = {"A": (1, 0, 88, True), "B": (1, 0, 88, False), "2A": (2, 2, 92, True), "2B": (2, 2, 92, False)}


class Refused(Exception):
    """A log a verifier does not accept."""


def b64int(s):
    n = 0
    for ch in s:
        n = n * 64 + B64.index(ch)
    return n


def signatures(attached):
    """The indexed signatures attached to an event: (index, ondex or None, raw)."""
    m = COUNTER.match(attached)
    if not m:
        raise Refused("what is attached is not one group of controller signatures")
    count, rest, out = b64int(m.group(1)), attached[4:], []
    for _ in range(count):
        code = "2" + rest[1] if rest.startswith("2") else rest[0]
        if code not in CODES:
            raise Refused("a signature has a code no indexed Ed25519 signature has")
        isz, osz, size, opens = CODES[code]
        text, rest = rest[:size], rest[size:]
        if len(text) != size:
            raise Refused("a signature is cut short")
        head = len(code)
        index = b64int(text[head:head + isz])
        ondex = b64int(text[head + isz:head + isz + osz]) if osz else index
        if not opens:
            ondex = None
        raw = base.unb64url("AA" + text[head + isz + osz:])
        if len(raw) != 66 or raw[:2] != b"\x00\x00":
            raise Refused("a signature is not 64 bytes in canonical form")
        out.append((index, ondex, raw[2:]))
    if rest:
        raise Refused("something more than the signatures is attached")
    return out


def weight(w):
    f = Fraction(w)
    if f < 0 or f > 1:
        raise Refused("a weight is outside 0 to 1")
    return f


def met(threshold, places):
    """Whether the signatures at places meet a threshold, read as KERI does.
    A string is a count in hex. A list of strings is one clause of weights,
    one per place in order; a list of lists is several clauses, each over the
    places after the one before, all of which must reach 1. An element
    {"w": [weights]} is a group over len(weights) places worth w where its
    own weights reach 1."""
    if isinstance(threshold, str):
        return len(places) >= owned.number(threshold)
    clauses = threshold if threshold and all(isinstance(c, list) for c in threshold) else [threshold]
    at = 0
    for clause in clauses:
        total = Fraction(0)
        for element in clause:
            if isinstance(element, dict):
                (w, group), = element.items()
                inner = Fraction(0)
                for g in group:
                    if at in places:
                        inner += weight(g)
                    at += 1
                if inner >= 1:
                    total += weight(w)
            else:
                if at in places:
                    total += weight(element)
                at += 1
        if total < 1:
            return False
    return True


def weighed(threshold):
    """How many places a weighted threshold gives a weight to, a group's
    places each counted; None for a count, which weighs no place."""
    if isinstance(threshold, str):
        return None
    clauses = threshold if threshold and all(isinstance(c, list) for c in threshold) else [threshold]
    n = 0
    for clause in clauses:
        for element in clause:
            if isinstance(element, dict):
                if len(element) != 1:
                    raise Refused("a group of weights has more than one weight of its own")
                (_, group), = element.items()
                n += len(group)
            else:
                n += 1
    return n


def one_weight_each(place, ev):
    """A weighted threshold gives one weight to each key it is over: kt to
    each of k, nt to each of n."""
    for name, threshold, listed in (("kt", ev["kt"], ev["k"]), ("nt", ev["nt"], ev["n"])):
        n = weighed(threshold)
        if n is not None and n != len(listed):
            raise Refused("event %d's %s gives %d weights for %d keys" % (place, name, n, len(listed)))


def read(message):
    m = VERSION.match(message)
    if not m:
        raise Refused("a message does not begin with a version 1 JSON event")
    size = int(m.group(1), 16)
    raw, attached = message[:size], message[size:]
    ev = json.loads(raw)
    if ev["d"] != owned.said_of(raw, ev):
        raise Refused("an event's digest is not the digest of its bytes")
    return raw, ev, signatures(attached)


def judge(messages):
    """Accept the log, or raise Refused naming the event that is not."""
    state = None  # (identifier, digest, sn, keys, kt, next digests, nt) in force
    for place, message in enumerate(messages):
        raw, ev, sigs = read(message)
        t = ev["t"]
        if (place == 0) != (t == "icp") or t not in ("icp", "rot"):
            raise Refused("event %d is a %s, which this log cannot hold there" % (place, t))
        if state is not None:
            ident, said, sn, _, _, prior_next, prior_nt = state
            if ev["i"] != ident or ev["p"] != said or owned.number(ev["s"]) != sn + 1:
                raise Refused("event %d does not follow the event before" % place)
        elif owned.number(ev["s"]) != 0:
            raise Refused("the inception is not at sequence number 0")
        one_weight_each(place, ev)
        keys = ev["k"]
        current, exposed = set(), set()
        for index, ondex, sig in sigs:
            if index >= len(keys):
                raise Refused("event %d has a signature for a key it does not list" % place)
            if not base.ed25519_verify(base.qb64_raw("D", keys[index], 32), sig, raw.encode()):
                continue  # a signature that does not verify counts for nothing
            current.add(index)
            if state is not None and ondex is not None:
                if ondex >= len(prior_next):
                    raise Refused("event %d has a signature for a digest the event before does not list" % place)
                if base.digest(keys[index].encode()) == prior_next[ondex]:
                    exposed.add(ondex)
        if not met(ev["kt"], current):
            raise Refused("event %d does not meet its own signing threshold" % place)
        if state is not None and not met(prior_nt, exposed):
            raise Refused("event %d does not meet the next threshold the event before set" % place)
        state = (ev["i"], ev["d"], owned.number(ev["s"]), keys, ev["kt"], ev["n"], ev["nt"])


def public_key(seed):
    """The Ed25519 public key a 32-byte seed makes (RFC 8032, section 5.1.5)."""
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    y0 = 4 * pow(5, -1, base._P) % base._P
    x, y = base._mul(a, (base._recover_x(y0, 0), y0))
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def check_places(case, seeds):
    """Each signature the file names is attached at that place, by the key
    the event lists there, which is the key the named seed makes, and
    verifies under it."""
    for place, (message, named) in enumerate(zip(case["messages"], case["signatures"])):
        raw, ev, sigs = read(message)
        if len(sigs) != len(named):
            raise AssertionError("event %d carries %d signatures, the file names %d" % (place, len(sigs), len(named)))
        for (index, ondex, sig), n in zip(sigs, named):
            if ev["t"] == "icp" and ondex == index:
                ondex = None  # an inception opens no digest
            if index != n["index"] or ondex != n.get("ondex"):
                raise AssertionError("event %d: %s signed at %s/%s, the file says %s/%s" % (
                    place, n["key"], index, ondex, n["index"], n.get("ondex")))
            key = base.qb64_raw("D", ev["k"][index], 32)
            if public_key(bytes.fromhex(seeds[n["key"]])) != key:
                raise AssertionError("event %d: the key at %d is not %s's" % (place, index, n["key"]))
            if not base.ed25519_verify(key, sig, raw.encode()):
                raise AssertionError("event %d: %s's signature does not verify" % (place, n["key"]))


def main(path):
    with open(path) as f:
        vectors = json.load(f)
    bad = 0
    for case in vectors["cases"]:
        try:
            check_places(case, vectors["seeds"])
            judge(case["messages"])
            verdict, why = False, ""
        except Refused as e:
            verdict, why = True, str(e)
        except AssertionError as e:
            print("FAIL %s: %s" % (case["label"], e))
            bad += 1
            continue
        if verdict and case["refused"]:
            try:
                judge(case["messages"][:-1])
            except Refused as e:
                print("FAIL %s: refused before its last event: %s" % (case["label"], e))
                bad += 1
                continue
            if "event %d" % (len(case["messages"]) - 1) not in why:
                print("FAIL %s: refused for another event: %s" % (case["label"], why))
                bad += 1
                continue
        if verdict != case["refused"]:
            print("FAIL %s: %s%s" % (case["label"], "refused" if verdict else "accepted", ": " + why if why else ""))
            bad += 1
            continue
        print("ok   %-50s %s" % (case["label"], why or "accepted"))
    print("%d of %d cases judged as the file says" % (len(vectors["cases"]) - bad, len(vectors["cases"])))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
