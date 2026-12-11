#!/usr/bin/env python3
"""An independent check of archive-of-identity-vectors.json, written without Go.

Every archive carries, in its clear header, the last event of the key log it
holds (kel_sn, kel_said), the Blake3-256 digest of its
ciphertext, an HMAC-SHA256 commitment to its content key, and the identity's own
indexed signatures over a short text. This rebuilds, from the vectors' note and
the contract alone:

- the commitment;
- the header's one form: members in a fixed order, empty optional members left
  out, tiers, sections and key_slots always written and [] when empty, strings
  escaped as the note says; and that each refused header is refused (a duplicate
  or unknown member, another order or spelling, null for an empty list in a
  header with the identity's fields, or a writer's mark (written_by,
  writer_key_b64, auth_tag_b64) in a header of format version 3 or later, which
  never carries one);
- the unsigned header (identity_sigs left out, and auth_tag_b64, which only a
  header of version 1 or 2 has), its digest, and
  the archive text in the one form (keys sorted, no whitespace, every value a
  string);
- the one signature an archive carries: CESR indexed Ed25519 (code A, one
  index character; 88 characters) at index 0, the machine's own key, verified
  under the key at index 0 of the key state; the identity's whole threshold is not asked for, since it is the
  writing machine's own key;
- the check when an archive is made, giving the same refusal for each case.

Run: python3 -I check_archive_of_identity_vectors.py <archive-of-identity-vectors.json>
Needs the blake3 and cryptography modules.
"""
import base64
import hashlib
import hmac
import json
import sys

import blake3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def fail(msg):
    print("FAIL: " + msg)
    sys.exit(1)


def same(what, got, want):
    if got != want:
        fail("%s: got %r, want %r" % (what, got, want))


# --- CESR ---------------------------------------------------------------------

def qb64(code, raw):
    pad = (3 - len(raw) % 3) % 3
    text = base64.urlsafe_b64encode(b"\0" * pad + raw).decode().rstrip("=")
    return code + text[len(code) % 4:]


def blake3_qb64(data):
    return qb64("E", blake3.blake3(data).digest())


def verkey_raw(key):
    if not key.startswith("D") or len(key) != 44:
        fail("not an Ed25519 key: " + key)
    return base64.urlsafe_b64decode("A" + key[1:])[1:]


def indexed_sig(sig):
    if len(sig) != 88 or sig[0] != "A":
        return None, None
    index = B64.index(sig[1])
    raw = base64.urlsafe_b64decode("AA" + sig[2:])[2:]
    return index, raw


def verify_sig(text, sigs, place):
    """The one signature an archive carries, by the key at its index in the key
    state; the identity's whole threshold is not asked for. Answers that key,
    or None."""
    if len(sigs) != 1:
        return None
    i, raw = indexed_sig(sigs[0])
    if i is None or i != 0 or not place["keys"]:
        return None
    try:
        Ed25519PublicKey.from_public_bytes(verkey_raw(place["keys"][i])).verify(raw, text)
    except InvalidSignature:
        return None
    return place["keys"][i]


# --- the header's one form ----------------------------------------------------

def jstr(s, html=True):
    """A JSON string as Go's encoder writes it: U+2028 and U+2029 always
    escaped, and <, > and & escaped where html is set, as the header's one
    form has them and the archive text's does not."""
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch in "\b\f\n\r\t":
            out.append({"\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}[ch])
        elif o < 0x20 or (html and ch in "<>&") or o in (0x2028, 0x2029):
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jval(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return jstr(v)
    fail("a value this check does not write: %r" % (v,))


def obj(members):
    return "{" + ",".join(jstr(k) + ":" + v for k, v in members) + "}"


def arr(items):
    return "[" + ",".join(items) + "]"


HEADER = ["format_version", "created_at", "identity_aid", "tiers", "snapshot_type", "sections",
          "key_slots", "slot_policy", "argon2_params", "delta_state_digest_blake3_qb64",
          "self_sufficient", "external_pointers", "payload_nonce_b64", "written_by",
          "writer_key_b64", "auth_tag_b64", "bootstrap_b64", "bootstrap_nonce_b64",
          "and_wrapped_bek_b64", "and_nonce_b64", "kel_sn", "kel_said", "ciphertext_digest_qb64",
          "content_key_commitment_b64", "identity_sigs"]
ALWAYS = {"format_version", "created_at", "tiers", "snapshot_type", "sections", "key_slots",
          "slot_policy", "self_sufficient", "payload_nonce_b64"}
SLOT = [("type", True), ("policy", False), ("wrapped_bek_b64", True), ("nonce_b64", True),
        ("argon2_salt_b64", False), ("guardian_group_aid", False), ("threshold_m", False),
        ("threshold_n", False), ("ephemeral_pub_b64", False)]
SIGNED_FIELDS = ["kel_sn", "kel_said", "ciphertext_digest_qb64", "content_key_commitment_b64", "identity_sigs"]
# The first format that says nothing more of who wrote an archive than its
# identity's signature: its header never carries a writer's mark. A header of
# an earlier format may.
FORMAT_SIGNED = 3
WRITERS_MARK = ["written_by", "writer_key_b64", "auth_tag_b64"]


def empty(v):
    return v in (None, "", 0, [], {})


def canonical(h):
    members = []
    for name in HEADER:
        v = h.get(name)
        if name not in ALWAYS and empty(v):
            continue
        if name in ("tiers", "identity_sigs"):
            members.append((name, arr([jstr(x) for x in (v or [])])))
        elif name == "sections":
            members.append((name, arr([obj([("name", jstr(s["name"])),
                                            ("digest_blake3_qb64", jstr(s["digest_blake3_qb64"])),
                                            ("size_plaintext", jval(s["size_plaintext"]))]) for s in (v or [])])))
        elif name == "key_slots":
            members.append((name, arr([obj([(k, jval(s.get(k, "" if k != "threshold_m" else 0)))
                                            for k, always in SLOT if always or not empty(s.get(k))])
                                       for s in (v or [])])))
        elif name == "argon2_params":
            members.append((name, obj([(k, jval(v[k])) for k in ("memory_kib", "iterations", "parallelism", "salt_len")])))
        elif name == "external_pointers":
            members.append((name, arr([obj([(k, jval(p[k])) for k in ("domain", "locator", "key_ref", "size_bytes", "archived_at")
                                            if k in ("domain", "locator", "key_ref") or not empty(p.get(k))]) for p in v])))
        else:
            members.append((name, jval(v)))
    return obj(members).encode()


def parse_header(raw):
    dup = []

    def pairs(ps):
        keys = [k for k, _ in ps]
        if len(set(keys)) != len(keys):
            dup.append(True)
        return dict(ps)
    h = json.loads(raw, object_pairs_hook=pairs)
    return h, bool(dup)


def header_refused(raw):
    try:
        h, dup = parse_header(raw)
    except ValueError:
        return True
    if dup or set(h) - set(HEADER):
        return True
    if any(not empty(h.get(f)) for f in SIGNED_FIELDS):
        if any(h.get(k) is None for k in ("tiers", "sections", "key_slots")):
            return True
    if h.get("format_version", 0) >= FORMAT_SIGNED and any(not empty(h.get(f)) for f in WRITERS_MARK):
        return True
    return canonical(h) != raw.encode()


# --- the archive text -----------------------------------------------------------

def one_form(fields):
    return ("{" + ",".join(jstr(k, html=False) + ":" + jstr(fields[k], html=False)
                            for k in sorted(fields)) + "}").encode()


def unsigned_digest(h):
    u = dict(h)
    u.pop("auth_tag_b64", None)
    u.pop("identity_sigs", None)
    return blake3_qb64(canonical(u))


def archive_text(h):
    return one_form({
        "ciphertext_digest": h["ciphertext_digest_qb64"],
        "complete": "true" if h["snapshot_type"] == "full" and h["self_sufficient"] else "false",
        "content_key_commitment_b64": h["content_key_commitment_b64"],
        "created_at": h["created_at"],
        "identifier": h.get("identity_aid", ""),
        "kel_said": h["kel_said"],
        "kel_sn": h["kel_sn"],
        "role": "archive_of_identity",
        "unsigned_header_digest": unsigned_digest(h),
    })


def commitment(key, label):
    return base64.b64encode(hmac.new(key, label.encode(), hashlib.sha256).digest()).decode()


def checked(case, label):
    h, _ = parse_header(case["header"])
    ct = bytes.fromhex(case["ciphertext_hex"])
    key = bytes.fromhex(case["content_key_hex"])
    if any(empty(h.get(f)) for f in SIGNED_FIELDS):
        return "archive_not_signed"
    if blake3_qb64(ct) != h["ciphertext_digest_qb64"]:
        return "ciphertext_mismatch"
    if commitment(key, label) != h["content_key_commitment_b64"]:
        return "content_key_mismatch"
    place = case["place"]
    if place["sn"] != h["kel_sn"] or place["said"] != h["kel_said"]:
        return "archive_not_in_log"
    if not verify_sig(archive_text(h), h["identity_sigs"], place):
        return "identity_signature_invalid"
    if h["snapshot_type"] == "full" and h["self_sufficient"]:
        slots = h["key_slots"]
        if (not slots or len(slots) > 64 or any(s["type"] != "sealed_x25519_v1" for s in slots)
                or h.get("and_wrapped_bek_b64") or h.get("bootstrap_b64") or h["slot_policy"] != "or"):
            return "archive_needs_more_than_an_owner"
    return ""


def main():
    if len(sys.argv) != 2:
        fail("usage: check_archive_of_identity_vectors.py <vectors.json>")
    v = json.load(open(sys.argv[1], encoding="utf-8"))

    # The same answer the core's one form gives (internal/oneform's
    # TestTheOneFormEscapesAsGoDoes): U+2028 and U+2029 escaped, <, > and &
    # not, control characters in their short form or as lower-case \u.
    same("one form", one_form({"b": "\u2028\u2029<>&\b\x01\"\\", "a": "\u00e9"}).decode(),
         '{"a":"\u00e9","b":"\\u2028\\u2029<>&\\b\\u0001\\"\\\\"}')

    c = v["content_key_commitment"]
    same("commitment", commitment(bytes.fromhex(c["content_key_hex"]), c["label"]), c["commitment_b64"])

    for h in v["canonical_header"]:
        if h["refused"]:
            if not header_refused(h["bytes"]):
                fail("canonical_header %s: accepted, and must be refused" % h["name"])
            continue
        same("canonical_header %s" % h["name"], canonical(json.loads(h["bytes"])).decode(), h["bytes"])
        if header_refused(h["bytes"]):
            fail("canonical_header %s: refused, and must be accepted" % h["name"])

    for a in v["archive_text"]:
        h = json.loads(a["header"])
        same("archive_text %s ciphertext digest" % a["name"], blake3_qb64(bytes.fromhex(a["ciphertext_hex"])), h["ciphertext_digest_qb64"])
        same("archive_text %s unsigned header" % a["name"], unsigned_digest(h), a["unsigned_header_digest"])
        same("archive_text %s text" % a["name"], archive_text(h).decode(), a["text"])
        same("archive_text %s header" % a["name"], canonical(h).decode(), a["header"])
        if not verify_sig(a["text"].encode(), a["identity_sigs"], a["place"]):
            fail("archive_text %s: the identity's signatures do not verify" % a["name"])

    for s in v["identity_sigs_by_type"]:
        key = verify_sig(s["text"].encode(), s["identity_sigs"], s["place"])
        same("identity_sigs_by_type %s" % s["name"], key is not None, s["ok"])
        same("identity_sigs_by_type %s signed by" % s["name"], key or "", s.get("signed_by", ""))
        if s.get("refusal") == "not_the_machines_key" and indexed_sig(s["identity_sigs"][0])[0] == 0:
            fail("identity_sigs_by_type %s: refused as not the machine's key, and it is at index 0" % s["name"])

    r = v["identity_sigs_after_rotation"]
    if not verify_sig(r["text"].encode(), r["identity_sigs"], r["place_at_kel_sn"]):
        fail("after rotation: the signatures do not verify against the key state at kel_sn")
    if verify_sig(r["text"].encode(), r["identity_sigs"], r["place_now"]):
        fail("after rotation: the signatures verify against the keys in force now, which never signed")

    for case in v["checked_when_made"]:
        same("checked_when_made %s" % case["name"], checked(case, c["label"]), case["refusal"])

    print("OK: archive-of-identity vectors agree")


main()
