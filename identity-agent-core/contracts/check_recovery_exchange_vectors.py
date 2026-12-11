#!/usr/bin/env python3
"""An independent check of recovery-exchange-vectors.json, written without Go.

A restore by an owner's approval (contracts/recovery/recovery-exchange.md):
the restore binding a machine's report covers, its report data and the six
digits both screens show; the firmware minimum; the content key sealed by HPKE
(RFC 9180, implemented here from the RFC: DHKEM(X25519, HKDF-SHA256),
HKDF-SHA256, AES-256-GCM, base mode); the approval, decline and status texts in
the one form and their signatures; an archive's header digest; and the checks a
machine makes of an approval's text and a device makes of an offer before any
network step, each giving the code the vectors name.

The header's one form is the archive vectors' (check_archive_of_identity_vectors.py),
repeated here so each check stands alone.

Run: python3 -I check_recovery_exchange_vectors.py <recovery-exchange-vectors.json>
Needs the blake3 and cryptography modules.
"""
import base64
import datetime
import hashlib
import hmac
import json
import struct
import sys

import blake3
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization

B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

def fail(msg):
    print("FAIL: " + msg)
    sys.exit(1)


def same(what, got, want):
    if got != want:
        fail("%s: got %r, want %r" % (what, got, want))


# --- CESR ---------------------------------------------------------------------

# The codes a machine refuses with (the contract's "Refusal codes", those a
# machine gives), and which code each state may carry in an answer about an
# exchange.
MACHINE_CODES = {
    "archive_too_large", "request_too_large", "archive_not_eligible", "archive_needs_more_than_an_owner",
    "header_not_canonical", "exchange_in_progress", "offer_expired", "witnesses_unreachable",
    "archive_not_in_log", "identity_signature_invalid", "not_the_machines_key", "ownership_changed",
    "content_key_mismatch", "exchange_unknown", "already_approved_or_ended", "approvals_count",
    "wrong_purpose", "text_mismatch", "not_the_expected_owner", "owner_log_invalid", "signature_invalid",
    "not_owned", "log_not_as_approved", "ciphertext_mismatch", "sealed_key_mismatch", "archive_damaged",
    "not_this_identity", "seed_does_not_match_log", "duplicity", "no_room",
    "interrupted", "internal", "check_machine_spent", "restore_by_approval_only", "abandoned",
    "machine_holds_an_identity", "root_seed_refused", "no_witnesses", "more_than_one_key", "keys_moved_since_this_backup",
    "other_owners_must_sign", "owner_key_not_committed", "owner_did_not_sign", "not_the_approvers_opening",
    "archive_newer_than_this_software",
}
# The codes a device refuses with, any of which a decline can carry; they
# reach an answer about an exchange only as refused.
DEVICE_CODES = {
    "archive_not_eligible", "archive_needs_more_than_an_owner", "header_not_canonical", "origin_mismatch",
    "offer_expired", "attestation_missing", "attestation_chain_invalid", "attestation_chain_unavailable",
    "attestation_binding_mismatch", "debug_allowed", "measurement_not_accepted", "tcb_below_minimum",
    "tcb_policy_missing", "not_an_owner", "owner_identity_given_up", "witnesses_unreachable",
    "archive_not_in_log", "identity_signature_invalid", "not_the_machines_key", "ownership_changed",
    "still_running", "cannot_open", "content_key_mismatch", "declined", "internal",
    "stop_not_confirmed", "no_witnesses", "more_than_one_key", "other_owners_must_sign",
    "archive_newer_than_this_software",
}
REFUSED_CODES = MACHINE_CODES | DEVICE_CODES


def status_is_one_the_contract_gives(state, code, name):
    allowed = {
        "offered": {""}, "opening": {"", "witnesses_unreachable"},
        # restoring carries witnesses_unreachable while it waits, or the code
        # it was refused with while the machine puts back what it wrote
        "restoring": {""} | MACHINE_CODES,
        # the recovery rotation is made and signed by the machine, and waits
        # for the owner's device to sign it
        "awaiting_owners": {""}, "live": {""}, "passed": {""},
        "refused": REFUSED_CODES, "expired": {""}, "unknown": {""},
    }
    if state not in allowed:
        fail("status %s: no such state %r" % (name, state))
    if code not in allowed[state]:
        fail("status %s: %r is not a code %s carries" % (name, code, state))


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

def jstr(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch in "\b\f\n\r\t":
            out.append({"\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}[ch])
        elif o < 0x20 or ch in "<>&" or o in (0x2028, 0x2029):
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
# The newest format, and the first that says nothing more of who wrote an
# archive than its identity's signature: its header never carries a writer's
# mark. A header of an earlier format may.
FORMAT_VERSION = 3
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
    if h.get("format_version", 0) >= FORMAT_VERSION and any(not empty(h.get(f)) for f in WRITERS_MARK):
        return True
    return canonical(h) != raw.encode()


# --- the archive text -----------------------------------------------------------


# --- texts and signatures -------------------------------------------------------

def one_form(fields):
    return ("{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + json.dumps(fields[k], ensure_ascii=False)
                            for k in sorted(fields)) + "}").encode()


def raw_pub(key_b64_or_qb64):
    if key_b64_or_qb64.startswith("D") and len(key_b64_or_qb64) == 44:
        return verkey_raw(key_b64_or_qb64)
    return base64.b64decode(key_b64_or_qb64)


def verify_0b(text, sig, key):
    if not sig.startswith("0B") or len(sig) != 88:
        return False
    raw = base64.urlsafe_b64decode("AA" + sig[2:])[2:]
    try:
        Ed25519PublicKey.from_public_bytes(raw_pub(key)).verify(raw, text)
        return True
    except InvalidSignature:
        return False


def verify_indexed0(text, sig, key):
    i, raw = indexed_sig(sig)
    if i != 0:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(raw_pub(key)).verify(raw, text)
        return True
    except InvalidSignature:
        return False


# --- the binding -----------------------------------------------------------------

def restore_binding(f):
    h = blake3.blake3(b"IA-BOX-RESTORE-V1")
    for k in ("exchange_id", "purpose", "machine_url", "restore_public_key_b64", "backup_signing_key",
              "header_digest", "expires_at"):
        v = f[k].encode()
        h.update(struct.pack(">I", len(v)))
        h.update(v)
    return base64.urlsafe_b64encode(h.digest()).decode().rstrip("=")


def report_data(binding, nonce):
    return blake3.blake3(("IA-SNP-BIND-V1\n" + binding + "\n" + nonce).encode()).digest() + bytes(32)


def match_number(binding):
    raw = base64.urlsafe_b64decode(binding + "=" * (-len(binding) % 4))
    return "%06d" % (struct.unpack(">I", raw[:4])[0] % 1000000)


# --- HPKE, RFC 9180 --------------------------------------------------------------

KEM_ID, KDF_ID, AEAD_ID = 0x0020, 0x0001, 0x0002
KEM_SUITE = b"KEM" + struct.pack(">H", KEM_ID)
HPKE_SUITE = b"HPKE" + struct.pack(">HHH", KEM_ID, KDF_ID, AEAD_ID)
INFO = b"identity-agent-restore-content-key-v1"


def extract(salt, ikm):
    return hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()


def expand(prk, info, n):
    out, block, i = b"", b"", 1
    while len(out) < n:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:n]


def labeled_extract(suite, salt, label, ikm):
    return extract(salt, b"HPKE-v1" + suite + label + ikm)


def labeled_expand(suite, prk, label, info, n):
    return expand(prk, struct.pack(">H", n) + b"HPKE-v1" + suite + label + info, n)


def derive_key_pair(ikm):
    prk = labeled_extract(KEM_SUITE, b"", b"dkp_prk", ikm)
    sk = X25519PrivateKey.from_private_bytes(labeled_expand(KEM_SUITE, prk, b"sk", b"", 32))
    return sk, sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def shared_secret(dh, kem_context):
    prk = labeled_extract(KEM_SUITE, b"", b"eae_prk", dh)
    return labeled_expand(KEM_SUITE, prk, b"shared_secret", kem_context, 32)


def key_schedule(ss, info=INFO):
    psk_id_hash = labeled_extract(HPKE_SUITE, b"", b"psk_id_hash", b"")
    info_hash = labeled_extract(HPKE_SUITE, b"", b"info_hash", info)
    ctx = b"\x00" + psk_id_hash + info_hash
    secret = labeled_extract(HPKE_SUITE, ss, b"secret", b"")
    return labeled_expand(HPKE_SUITE, secret, b"key", ctx, 32), labeled_expand(HPKE_SUITE, secret, b"base_nonce", ctx, 12)


def dh_checked(sk, pk):
    """X25519, refusing the all-zero shared secret as RFC 9180 section 7.1.4 requires."""
    try:
        dh = sk.exchange(X25519PublicKey.from_public_bytes(pk))
    except ValueError:
        raise ValueError("an all-zero shared secret")
    if dh == bytes(32):
        raise ValueError("an all-zero shared secret")
    return dh


def seal(pk_r, ikm_e, pt, aad):
    sk_e, enc = derive_key_pair(ikm_e)
    dh = dh_checked(sk_e, pk_r)
    key, nonce = key_schedule(shared_secret(dh, enc + pk_r))
    return enc + AESGCM(key).encrypt(nonce, pt, aad)


def open_sealed(sk_r, pk_r, sealed, aad):
    enc, ct = sealed[:32], sealed[32:]
    dh = dh_checked(sk_r, enc)
    key, nonce = key_schedule(shared_secret(dh, enc + pk_r))
    return AESGCM(key).decrypt(nonce, ct, aad)


# --- what a machine and a device judge -------------------------------------------

def judge_approval(own, text):
    try:
        fields = json.loads(text)
    except ValueError:
        return "text_mismatch"
    names = ["attestation_nonce", "backup_signing_key", "ciphertext_digest", "exchange_id", "expires_at",
             "header_digest", "identifier", "kel_said", "kel_sn", "machine_url", "measurement", "owner_aid",
             "restore_public_key_b64", "role", "sealed_key_digest", "witnessed_said", "witnessed_sn"]
    owner_names = ["owner_key", "owner_next_digest", "owner_next_post_quantum_digest"]
    named = [n for n in owner_names if n in fields]
    if named:
        names = sorted(names + owner_names)
    if sorted(fields) != names or any(v == "" for n, v in fields.items() if n in owner_names) or any(not isinstance(v, str) for v in fields.values()) or one_form(fields) != text.encode():
        return "text_mismatch"
    if fields["role"] != own["kind"]:
        return "wrong_purpose"
    if named and fields["role"] != "restore_identity":
        return "text_mismatch"
    supplied = {"backup_signing_key": "backup_signing_key", "ciphertext_digest": "ciphertext_digest",
                "exchange_id": "exchange_id", "expires_at": "expires_at", "header_digest": "header_digest",
                "identifier": "identifier", "kel_said": "kel_said", "kel_sn": "kel_sn",
                "machine_url": "machine_url", "measurement": "measurement",
                "restore_public_key_b64": "restore_public_key_b64"}
    if any(fields[k] != own[v] for k, v in supplied.items()):
        return "text_mismatch"
    if fields["owner_aid"] != own["expected_owner"] or fields["attestation_nonce"] not in own["nonces"]:
        return "not_the_expected_owner"
    return ""


def eligible(h):
    if any(empty(h.get(f)) for f in SIGNED_FIELDS):
        return "archive_not_eligible"
    if h["snapshot_type"] != "full" or not h["self_sufficient"]:
        return "archive_not_eligible"
    slots = h["key_slots"]
    if (not slots or len(slots) > 64 or any(s["type"] != "sealed_x25519_v1" for s in slots)
            or h.get("and_wrapped_bek_b64") or h.get("bootstrap_b64") or h["slot_policy"] != "or"):
        return "archive_needs_more_than_an_owner"
    return ""


def when(s):
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")


def judge_offer(o, now):
    header = base64.b64decode(o["header_b64"])
    if blake3_qb64(header) != o["header_digest"]:
        return "header_not_canonical"
    try:
        newer = json.loads(header).get("format_version", 0) > FORMAT_VERSION
    except (ValueError, AttributeError, TypeError):
        newer = False
    if newer:
        return "archive_newer_than_this_software"
    if header_refused(header.decode()):
        return "header_not_canonical"
    why = eligible(json.loads(header))
    if why:
        return why
    exp, n = when(o["expires_at"]), when(now)
    if n > exp or (exp - n).total_seconds() > 15 * 60:
        return "offer_expired"
    if restore_binding({"exchange_id": o["exchange_id"], "purpose": o["purpose"], "machine_url": o["machine_url"],
                        "restore_public_key_b64": o["restore_public_key_b64"], "backup_signing_key": o["backup_signing_key"],
                        "header_digest": o["header_digest"], "expires_at": o["expires_at"]}) != o["attestation_binding"]:
        return "attestation_binding_mismatch"
    return ""


def tcb_ok(hexv, m):
    raw = bytes.fromhex(hexv)
    got = {"Bootloader": raw[0], "TEE": raw[1], "SNP": raw[6], "Microcode": raw[7]}
    return all(got[k] >= m[k] for k in got)


# One of RFC 9180's published test vectors for exactly this suite (mode 0,
# DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM), so a mistake both
# implementations here shared would still be caught.
RFC9180 = {
    "info": "4f6465206f6e2061204772656369616e2055726e",
    "ikmE": "2cd7c601cefb3d42a62b04b7a9041494c06c7843818e0ce28a8f704ae7ab20f9",
    "ikmR": "dac33b0e9db1b59dbbea58d59a14e7b5896e9bdf98fad6891e99d1686492b9ee",
    "pkRm": "430f4b9859665145a6b1ba274024487bd66f03a2dd577d7753c68d7d7d00c00c",
    "enc": "6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256",
    "shared_secret": "3101c54c3a4f87439eaac080699ed9bbcc726ffe44e860c0424ccb7e3e2ead7b",
    "key": "f50b0609186798729ed0564b36ef2ef8044f1f9d05636874d1f46c819c7a669f",
    "base_nonce": "151d9929e2449747889bc923",
    "aad": "436f756e742d30",
    "pt": "4265617574792069732074727574682c20747275746820626561757479",
    "ct": "e5d84cd531cfb583096e7cfa9641bd3079cf3a91cda813c52deb5f512be9931980a41de125a925cdad859d5b7a",
}


def check_rfc9180():
    r = {k: bytes.fromhex(v) for k, v in RFC9180.items()}
    _, pk_r = derive_key_pair(r["ikmR"])
    same("RFC 9180 pkRm", pk_r.hex(), RFC9180["pkRm"])
    sk_e, enc = derive_key_pair(r["ikmE"])
    same("RFC 9180 enc", enc.hex(), RFC9180["enc"])
    ss = shared_secret(dh_checked(sk_e, pk_r), enc + pk_r)
    same("RFC 9180 shared_secret", ss.hex(), RFC9180["shared_secret"])
    key, nonce = key_schedule(ss, r["info"])
    same("RFC 9180 key", key.hex(), RFC9180["key"])
    same("RFC 9180 base_nonce", nonce.hex(), RFC9180["base_nonce"])
    same("RFC 9180 ct", AESGCM(key).encrypt(nonce, r["pt"], r["aad"]).hex(), RFC9180["ct"])


def main():
    check_rfc9180()
    if len(sys.argv) != 2:
        fail("usage: check_recovery_exchange_vectors.py <vectors.json>")
    v = json.load(open(sys.argv[1], encoding="utf-8"))
    seeds = {k: bytes.fromhex(x) for k, x in v["seeds_hex"].items()}

    for b in v["restore_binding"]:
        binding = restore_binding(b["fields"])
        same("binding %s" % b["fields"]["purpose"], binding, b["binding"])
        same("report data", report_data(binding, b["nonce"]).hex(), b["report_data_hex"])
        same("match number", match_number(binding), b["match_number"])

    for t in v["minimum_tcb"]:
        same("minimum tcb %s" % t["reported_tcb_hex"], tcb_ok(t["reported_tcb_hex"], t["minimum"]), t["ok"])

    h = v["hpke"]
    sk_r, pk_r = derive_key_pair(seeds["restore_ikm"])
    same("restore key", base64.b64encode(pk_r).decode(), h["restore_public_key_b64"])
    sealed = seal(pk_r, seeds["hpke_ikm_e"], seeds["content_key"], h["aad"].encode())
    same("sealed key", base64.b64encode(sealed).decode(), h["sealed_key_b64"])
    same("sealed key digest", blake3_qb64(sealed), h["sealed_key_digest"])
    same("opened", open_sealed(sk_r, pk_r, sealed, h["aad"].encode()), seeds["content_key"])
    for r in h["refused"]:
        try:
            open_sealed(sk_r, pk_r, base64.b64decode(r["sealed_key_b64"]), r["aad"].encode())
            fail("hpke %s opened" % r["name"])
        except (InvalidTag, ValueError):
            pass
    for r in h["refused_to_seal"]:
        try:
            seal(base64.b64decode(r["sealed_key_b64"]), seeds["hpke_ikm_e"], seeds["content_key"], r["aad"].encode())
            fail("hpke sealed to %s" % r["name"])
        except ValueError:
            pass

    owner = Ed25519PrivateKey.from_private_bytes(seeds["owner_ed25519"])
    owner_pub = owner.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    for s in v["approval_text"] + [v["decline_text"]]:
        same("text %s" % s["name"], one_form(s["fields"]).decode(), s["text"])
        same("key %s" % s["name"], verkey_raw(s["key"]), owner_pub)
        if not verify_indexed0(s["text"].encode(), s["signature"], s["key"]):
            fail("signature %s" % s["name"])
    machine = Ed25519PrivateKey.from_private_bytes(seeds["machine_backup_ed25519"])
    machine_pub = machine.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    for s in v["restore_status"]:
        status_is_one_the_contract_gives(s["fields"]["state"], s["fields"]["code"], s["name"])
        same("status %s" % s["name"], one_form(s["fields"]).decode(), s["text"])
        same("status key", base64.b64decode(s["key"]), machine_pub)
        if not verify_0b(s["text"].encode(), s["signature"], s["key"]):
            fail("status signature %s" % s["name"])

    f = base64.b64decode(v["header_digest"]["file_b64"])
    if f[:4] != b"IAB1":
        fail("not an archive")
    n = struct.unpack(">I", f[4:8])[0]
    same("header digest", blake3_qb64(f[8:8 + n]), v["header_digest"]["header_digest"])

    own = v["machine_refusals"]["machine_values"]
    for c in v["machine_refusals"]["cases"]:
        same("machine %s" % c["name"], judge_approval(own, c["text"]), c["code"])
    for c in v["device_refusals"]:
        same("device %s" % c["name"], judge_offer(c["offer"], c["now"]), c["code"])
    for c in v["two_purposes"]:
        o = dict(own, kind=c["machine_told"])
        text = next(x["text"] for x in v["approval_text"] if x["name"] == c["approval_role"])
        fields = json.loads(text)
        fields["role"] = c["approval_role"]
        same("two purposes %s/%s" % (c["machine_told"], c["approval_role"]), judge_approval(o, one_form(fields).decode()), c["code"])

    print("OK: recovery exchange vectors agree")


main()
