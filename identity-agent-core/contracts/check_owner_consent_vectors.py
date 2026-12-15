#!/usr/bin/env python3
"""An independent check of owner-consent-vectors.json, written without Go.

Everything is rebuilt from owner-consent/owner-consent.md: the seven lines an
owner signs to consent to one request (IA-CONSENT-V1), the digests of the body
and of the Ask, and the Ed25519 signature on each vector. The digest encoding
and the Ed25519 verifier are the ones check_ai_agent_vectors.py already holds,
imported rather than copied.

Run: python3 -I check_owner_consent_vectors.py <owner-consent-vectors.json>
Needs the blake3 module (pip install blake3).
"""
import importlib.util
import json
import os
import sys

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("agent_vectors", os.path.join(here, "check_ai_agent_vectors.py"))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

failures = []


def fail(what):
    failures.append(what)
    print("MISMATCH " + what)


def signed_string(v):
    """IA-CONSENT-V1: seven lines, the body's digest on the sixth and the
    Ask's on the seventh."""
    return "\n".join(["IA-CONSENT-V1", v["for"], v["method"].upper(), v["path"], v["timestamp"],
                      base.digest(bytes.fromhex(v["body_hex"])), base.digest(bytes.fromhex(v["ask_hex"]))])


def check(v, set_):
    """Accepted, or the first reason a verifier refuses it."""
    lines = v["signed"].split("\n")
    if len(lines) != 7 or lines[0] != "IA-CONSENT-V1":
        return "not_a_consent"
    if lines[1] != set_["identity_agent"]:
        return "other_identity_agent"
    try:
        pub = base.qb64_raw("D", set_["verkey"], 32)
        sig = base.qb64_raw("0B", v["signature"], 64)
        ok = base.ed25519_verify(pub, sig, v["signed"].encode())
    except ValueError:
        ok = False
    if not ok:
        return "bad_signature"
    if lines[5] != base.digest(bytes.fromhex(v["body_hex"])):
        return "other_body"
    return None


def main():
    set_ = json.load(open(sys.argv[1]))
    for v in set_["vectors"]:
        if v["body_digest"] != base.digest(bytes.fromhex(v["body_hex"])):
            fail("%s: the body's digest is %s, the file says %s" % (v["name"], base.digest(bytes.fromhex(v["body_hex"])), v["body_digest"]))
        if v["ask_digest"] != base.digest(bytes.fromhex(v["ask_hex"])):
            fail("%s: the Ask's digest is %s, the file says %s" % (v["name"], base.digest(bytes.fromhex(v["ask_hex"])), v["ask_digest"]))
        if v["signed"] != signed_string(v):
            fail("%s: python builds %r, the file says %r" % (v["name"], signed_string(v), v["signed"]))
        why = check(v, set_)
        if why is None and (not v["accepted"] or v.get("refused")):
            fail("%s: python accepts it, the file says refused %r" % (v["name"], v.get("refused")))
        if why is not None and (v["accepted"] or v.get("refused") != why):
            fail("%s: python refuses it for %s, the file says accepted %r, refused %r" % (v["name"], why, v["accepted"], v.get("refused")))
    if failures:
        sys.exit(1)
    print("owner-consent-vectors.json: %d vectors agree" % len(set_["vectors"]))


main()
