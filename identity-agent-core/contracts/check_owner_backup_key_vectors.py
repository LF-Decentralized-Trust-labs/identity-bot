#!/usr/bin/env python3
"""An independent check of owner-backup-key-vectors.json, written without Go.

Everything is rebuilt from owner-backup-key/owner-backup-key.md: the statement
an owner signs, what an Identity Agent refuses it for, and the receipt the
owner's device believes. The digest encoding and the Ed25519 verifier are the
ones check_ai_agent_vectors.py already holds, imported rather than copied.

Run: python3 -I check_owner_backup_key_vectors.py <owner-backup-key-vectors.json>
Needs the blake3 module (pip install blake3).
"""
import base64
import binascii
import importlib.util
import json
import os
import re
import sys

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("agent_vectors", os.path.join(here, "check_ai_agent_vectors.py"))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

ROLE = "an_owner_gives_the_key_that_opens_the_backups"
RECEIPT_ROLE = "the_key_an_owner_gave_is_recorded"
FIELDS = {"role", "organisation", "prior_said", "prior_sn", "owner_aid", "backup_seal_public_key_b64",
          "backup_seal_owner_bytes_b64", "ask"}
P = 2**255 - 19
# The u-coordinates of small order (RFC 7748, section 6.1): the shared secret
# is zero whatever the other key is.
SMALL_ORDER = {0, 1, P - 1,
               325606250916557431795983626356110631294008115727848805560023387167927233504,
               39382357235489614581723060781553021112529911719440698176882885853963445705823}
failures = []


def fail(what):
    failures.append(what)
    print("MISMATCH " + what)


def one_form(fields):
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def b64_32(s):
    """The 32 bytes s is, in the one way standard base64 writes them, or None."""
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == 32 and base64.b64encode(raw).decode() == s else None


def is_digest(s):
    try:
        base.qb64_raw("E", s, 32)
        return True
    except ValueError:
        return False


def read(text):
    """The statement text is, or None."""
    try:
        f = json.loads(text)
    except ValueError:
        return None
    if not isinstance(f, dict) or set(f) != FIELDS or any(not isinstance(v, str) or not v for v in f.values()):
        return None
    if f["role"] != ROLE or one_form(f) != text or not re.fullmatch("0|[1-9a-f][0-9a-f]*", f["prior_sn"]):
        return None
    if not all(is_digest(f[k]) for k in ("organisation", "prior_said", "owner_aid", "ask")):
        return None
    key = b64_32(f["backup_seal_public_key_b64"])
    if key is None or b64_32(f["backup_seal_owner_bytes_b64"]) is None:
        return None
    if (int.from_bytes(key, "little") & (2**255 - 1)) % P in SMALL_ORDER:
        return None
    return f


def signed_by(verkey, signature, text):
    try:
        return base.ed25519_verify(base.qb64_raw("D", verkey, 32), base.qb64_raw("0B", signature, 64), text.encode())
    except ValueError:
        return False


def refused(v, org):
    """The first reason the Identity Agent refuses the statement for, or None."""
    f = read(v["statement"])
    if f is None:
        return "not_a_backup_key_statement"
    if f["ask"] != base.digest(org["ask"].encode()):
        return "ask_not_open"
    if f["organisation"] != org["identifier"]:
        return "other_organisation"
    if f["prior_said"] != org["newest_said"] or int(f["prior_sn"], 16) != org["newest_sn"]:
        return "key_log_differs"
    owners = org["owners"]
    if f["owner_aid"] not in owners:
        return "not_an_owner"
    # The first key is the Identity Agent's own; the owners' follow in order.
    if not signed_by(org["keys"][1 + owners.index(f["owner_aid"])], v["signature"], v["statement"]):
        return "bad_signature"
    return None


def believed(v, org):
    """Whether the device that sent the statement takes the receipt for it."""
    want = one_form({"role": RECEIPT_ROLE, "organisation": org["identifier"], "statement": base.digest(v["for_statement"].encode())})
    return v["receipt"] == want and signed_by(org["keys"][0], v["signature"], v["receipt"])


def main():
    set_ = json.load(open(sys.argv[1], encoding="utf-8"))
    org = set_["organisation"]
    for v in set_["statements"]:
        why = refused(v, org)
        if (why or "") != v["refused"]:
            fail("%s: python says %r, the file says %r" % (v["name"], why, v["refused"]))
    for v in set_["receipts"]:
        if believed(v, org) != v["believed"]:
            fail("%s: python says believed %r, the file says %r" % (v["name"], not v["believed"], v["believed"]))
    if not any(not v["refused"] for v in set_["statements"]) or not any(v["believed"] for v in set_["receipts"]):
        fail("no vector is accepted")
    if failures:
        sys.exit(1)
    print("owner-backup-key-vectors.json: %d statements and %d receipts agree" % (len(set_["statements"]), len(set_["receipts"])))


main()
