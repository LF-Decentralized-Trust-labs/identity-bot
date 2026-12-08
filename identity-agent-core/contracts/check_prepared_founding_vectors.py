#!/usr/bin/env python3
"""An independent check of prepared-founding-vectors.json, written without Go.

Whether an owner's device may anchor the founding a machine prepared (ADR-087,
decision 6, step 2). Everything here is rebuilt from
contracts/owned/prepared-founding.md: the steps in their order, the refusal
each gives, and what a founding that passes names.

The reading of JSON as written and of an `a` list element by element, and the
reading of owner seals, are the ones check_owned_vectors.py holds, as
owned.md defines them; its Ed25519 arithmetic, qb64 reader and Blake3 digest
come from check_ai_agent_vectors.py. Both are imported rather than copied.

Run: python3 -I check_prepared_founding_vectors.py <prepared-founding-vectors.json>
Needs the blake3 module (pip install blake3).
"""
import importlib.util
import json
import os
import re
import sys

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("owned_vectors", os.path.join(here, "check_owned_vectors.py"))
owned = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owned)
base = owned.base

# A founding's thresholds, exactly as they are written: the machine's key
# alone meets the signing threshold, and either key of the owner's next pair
# meets the next threshold.
THRESHOLDS = {"kt": '["1","0"]', "nt": '["1","1"]'}
ICP = ["v", "t", "d", "i", "s", "kt", "k", "nt", "n", "bt", "b", "c", "a"]
VERSION_ONE = re.compile(r"^KERI10JSON([0-9a-f]{6})_$")
MAX_PREPARED = 64 * 1024  # bytes of a message that are read at all
MAX_NESTING = 8  # the deepest an event may nest; a founding nests three deep
SIGNATURE = re.compile(r"^-AABAA[A-Za-z0-9_-]{86}$")


class Refused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def strings(value):
    """A JSON list of strings, from its text, or None."""
    try:
        out = json.loads(value)
    except ValueError:
        return None
    if not isinstance(out, list) or not all(isinstance(x, str) for x in out):
        return None
    return out


def depth_of(text):
    """How deep a JSON text's objects and lists nest, outside its strings."""
    depth = deepest = 0
    in_string = escaped = False
    for c in text:
        if in_string:
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif c in "{[":
            depth += 1
            deepest = max(deepest, depth)
        elif c in "}]":
            depth -= 1
    return deepest


def blanked(raw, field):
    """raw with the value of its first `field` replaced by 44 '#'."""
    m = re.search(r'"%s":"([^"]*)"' % field, raw)
    if not m or len(m.group(1)) != 44:
        raise Refused("not_its_digest")
    return raw[:m.start(1)] + "#" * 44 + raw[m.end(1):]


def check(case):
    message, want = case["prepared"], case["expected"]
    rule = want["witnesses"]

    # 1. Nothing over 64 KiB is read. Then one event, written the one way:
    # the message up to the brace that closes its first object, which must
    # be JSON.
    if len(message.encode()) > MAX_PREPARED:
        raise Refused("not_an_event")
    try:
        _, end = owned.DECODER.raw_decode(message)
    except (ValueError, RecursionError):
        raise Refused("not_an_event")
    raw, attached = message[:end], message[end:]
    if depth_of(raw) > MAX_NESTING:
        raise Refused("not_an_event")
    if not raw.startswith('{"v":"'):
        raise Refused("not_an_event")
    version = raw[len('{"v":"'):].split('"', 1)[0]
    m = VERSION_ONE.match(version)
    if not m:
        raise Refused("other_terms")
    if int(m.group(1), 16) != len(raw.encode()):
        raise Refused("not_an_event")
    if any(c == "\\" or not "!" <= c <= "~" for c in raw):
        raise Refused("not_canonical")
    try:
        ev = json.loads(raw)
        own = owned.members(raw)
    except ValueError:
        raise Refused("not_an_event")
    names = [key for _, key, _ in own]
    if not isinstance(ev, dict) or len(set(names)) != len(names):
        raise Refused("not_an_event")
    fields = {key: value for _, key, value in own}
    # Only an inception states thresholds to compare, so anything else is
    # answered as what it is first. A founding's thresholds are written
    # exactly as the contract states; anything else written there is another
    # term, whether or not it reads as a threshold.
    if fields.get("t") not in ('"icp"', '"dip"'):
        raise Refused("not_an_inception")
    for f, written in THRESHOLDS.items():
        if fields.get(f) != written:
            raise Refused("other_terms")
    if not isinstance(ev.get("t"), str) or not ev["t"]:
        raise Refused("not_an_event")
    for f in ("s", "bt"):
        if f in ev and (not isinstance(ev[f], str) or not owned.HEX.match(ev[f])):
            raise Refused("not_an_event")

    # 2. No delegator. 3. An inception. 4. The first event.
    if ev["t"] in ("dip", "drt") or "di" in ev:
        raise Refused("delegated")
    if ev["t"] != "icp":
        raise Refused("not_an_inception")
    if int(ev.get("s", "0"), 16) != 0 or "p" in ev:
        raise Refused("not_first")

    # 5. Its digest gives M.
    if not isinstance(ev.get("d"), str) or not isinstance(ev.get("i"), str):
        raise Refused("not_its_digest")
    text = blanked(raw, "d")
    if ev["i"].startswith("E"):
        text = blanked(text, "i")
    if base.digest(text.encode()) != ev["d"] or ev["i"] != ev["d"]:
        raise Refused("not_its_digest")

    # 6. The offered key, then the owner's key, and no other.
    keys = strings(fields.get("k", "null"))
    if keys is None:
        raise Refused("not_an_event")
    if keys != [want["key"], want["owner_key"]]:
        raise Refused("wrong_key")

    # 7. Exactly the owner's next pair: its classical next key's digest, then
    # its post-quantum one.
    nexts = strings(fields.get("n", "null"))
    if nexts is None:
        raise Refused("not_an_event")
    if nexts != [want["owner_next_digest"], want["owner_next_post_quantum_digest"]]:
        raise Refused("wrong_next_key")

    # 8. No configuration trait.
    if strings(fields.get("c", "null")) != []:
        raise Refused("other_terms")

    # 9. The owner set is exactly X, and its seal is the only seal.
    elements = owned.elements(raw)
    if any(el is owned.UNREADABLE or el is owned.ODD for el in elements):
        raise Refused("another_seal")
    try:
        owners = owned.owners_named(ev) or []
    except owned.Invalid:
        raise Refused("owner_not_exactly")
    x = want["owner"]
    if owners != [x]:
        raise Refused("owner_not_exactly")
    if elements != [(x, 0, x)]:
        raise Refused("another_seal")

    # 10. The witnesses are accepted.
    witnesses = strings(fields.get("b", "null"))
    if witnesses is None:
        raise Refused("not_an_event")
    accepted = set(rule.get("accepted") or [])
    if any(w not in accepted for w in witnesses) or len(set(witnesses)) != len(witnesses):
        raise Refused("witness_not_accepted")
    if not witnesses and not rule.get("none_allowed", False):
        raise Refused("witness_not_accepted")

    # 11. The threshold is accepted.
    if "bt" not in ev:
        raise Refused("not_an_event")
    threshold = int(ev["bt"], 16)
    least = max(1, rule.get("least_threshold", 0))
    if (not witnesses and threshold != 0) or (witnesses and not least <= threshold <= len(witnesses)):
        raise Refused("threshold_not_accepted")

    # 12. An event the engine accepts as written.
    if names != ICP:
        raise Refused("not_an_event")
    for k in keys:
        try:
            base.qb64_raw("D", k, 32)
        except ValueError:
            raise Refused("not_an_event")
    for w in witnesses:
        try:
            base.qb64_raw("B", w, 32)
        except ValueError:
            raise Refused("not_an_event")

    # 13. Signed by the offered key over exactly these bytes: exactly one
    # indexed signature, at place 0, and nothing else after the event.
    if not SIGNATURE.match(attached):
        raise Refused("not_signed")
    pub = base.qb64_raw("D", want["key"], 32)
    try:
        sig = base.qb64_raw("AA", attached[4:], 64)
    except ValueError:
        raise Refused("not_signed")
    if not base.ed25519_verify(pub, sig, raw.encode()):
        raise Refused("not_signed")
    return {"machine": ev["d"], "witnesses": witnesses, "threshold": threshold}


def main(path):
    with open(path, encoding="utf-8") as f:
        vectors = json.load(f)

    made = {owned.qb64("D", owned.public_key(bytes.fromhex(seed))) for seed in vectors["seeds"].values()}
    made_digests = {base.digest(key.encode()) for key in made}
    for name, w in vectors["witnesses"].items():
        base.same("witness %s: its identifier is its seed's key" % name,
                  owned.qb64("B", owned.public_key(bytes.fromhex(w["seed"]))), w["identifier"])

    seen = set()
    for case in vectors["cases"]:
        label = case["label"]
        if label in seen:
            base.fail("%s: the label is used twice" % label)
        seen.add(label)
        for key in (case["expected"]["key"], case["expected"]["owner_key"]):
            if key not in made:
                base.fail("%s: the key %s comes from no published seed" % (label, key))
        if case["expected"]["owner_next_digest"] not in made_digests:
            base.fail("%s: the owner's next digest is of no key from a published seed" % label)
        try:
            got = check(case)
        except Refused as r:
            got = {"refusal": r.code}
        except Exception as exc:  # noqa: BLE001 - report the case, never a traceback
            base.fail("%s: this script could not judge it: %s: %s" % (label, type(exc).__name__, exc))
            continue
        want = dict(case["expect"])
        if "refusal" not in want:
            want.setdefault("witnesses", [])
        base.same(label, got, want)

    if not vectors["cases"]:
        base.fail("no cases are published")
    if base.failures:
        print("%d mismatches" % len(base.failures))
        return 1
    print("ok: %d cases" % len(vectors["cases"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
