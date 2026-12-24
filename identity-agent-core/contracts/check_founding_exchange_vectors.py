#!/usr/bin/env python3
"""An independent check of founding-exchange-vectors.json, written without Go.

The texts a founding by an exchange signs (ADR-038 Amendment 2, ADR-087
Amendment 1) and the offer binding the machine's hardware vouches for, rebuilt
from contracts/founding/founding-exchange.md: each text is built again from the
request and the offer, or read and written again in the one form, and each
signature is checked against the key its seed gives.

Its Ed25519 arithmetic, qb64 reader and Blake3 come from check_ai_agent_vectors.py,
imported rather than copied.

Run: python3 -I check_founding_exchange_vectors.py <founding-exchange-vectors.json>
Needs the blake3 module (pip install blake3).
"""
import hashlib
import importlib.util
import json
import os
import sys

import blake3

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("base", os.path.join(here, "check_ai_agent_vectors.py"))
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


def text(fields):
    """The one form: keys sorted, no whitespace, "<", ">" and "&" as themselves,
    U+2028 and U+2029 escaped, everything else as JSON writes it in UTF-8."""
    for k, v in fields.items():
        if not isinstance(v, str):
            raise ValueError("%s is not a string" % k)
    out = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return out.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def did_digest(did):
    """SHA-256 of the DID's signed form, lowercase hex, or "" for none."""
    if not did:
        return ""
    b = b"IA-DIDCOMM-KEYS-V1"
    for f in ("aid", "ed25519", "mldsa65", "x25519", "mlkem768", "cipher_suite"):
        v = did.get(f, "").encode()
        b += len(v).to_bytes(4, "big") + v
    return hashlib.sha256(b).hexdigest()


def prepare_text(req, offer, role):
    founder = req.get("founded_owner") or {}
    return text({
        "backup_seal_public_keys_b64": ",".join(req.get("backup_seal_public_keys_b64") or []),
        "challenge": offer["challenge"],
        "claim_token": req.get("adoption_code", ""),
        "exchange_id": req.get("exchange_id", ""),
        "founded_owner_aid": founder.get("aid", ""),
        "founded_owner_public_key": founder.get("public_key", ""),
        "machine_backup_signing_key": offer["backup_signing_key"],
        "machine_public_key": offer["public_key"],
        "owner_agent_endpoint": req.get("owner_agent_endpoint", ""),
        "owner_aid": req.get("owner_aid", ""),
        "owner_did": did_digest(req.get("owner_did")),
        "owner_key": req.get("owner_key", ""),
        "owner_next_digest": req.get("owner_next_digest", ""),
        "owner_next_post_quantum_digest": req.get("owner_next_post_quantum_digest", ""),
        "owner_oobi": req.get("owner_oobi", ""),
        "owner_public_key": req.get("owner_public_key", ""),
        "role": role,
    })


def replace_text(req, offer, role):
    return text({
        "backup_seal_owner_bytes_b64": ",".join(req["backup_seal_owner_bytes_b64"]),
        "backup_seal_public_keys_b64": ",".join(req["backup_seal_public_keys_b64"]),
        "ceremony_id": req["ceremony_id"],
        "challenge": offer["challenge"],
        "exchange_id": req["exchange_id"],
        "expires_at": req["expires_at"],
        "from": req["from"],
        "machine_public_key": offer["public_key"],
        "organisation": req["organisation"],
        "role": role,
    })


def public_key(seed):
    """Ed25519 public key from a 32-byte seed (RFC 8032, section 5.1.5)."""
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    y0 = 4 * pow(5, -1, base._P) % base._P
    x, y = base._mul(a, (base._recover_x(y0, 0), y0))
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def binding(o):
    h = blake3.blake3(b"IA-BOX-OFFER-V4")
    for k in (o["public_key"], o["backup_signing_key"]):
        v = k.encode()
        h.update(len(v).to_bytes(4, "big") + v)
    return base.b64url(h.digest())


ROLES = {"prepare_founding", "founded_owner", "owner_key", "cancel_founding", "founding_status", "replace_machine"}
STATES = {"offered", "prepared", "committed", "expired", "unknown"}


def main():
    v = json.load(open(sys.argv[1], encoding="utf-8"))
    offer = v["offer"]
    for c in v["cases"]:
        label = c["label"]
        fields = json.loads(c["text"])
        role = fields.get("role")
        if role not in ROLES:
            base.fail("%s: role %r" % (label, role))
            continue
        if c.get("request") is not None:
            build = replace_text if role == "replace_machine" else prepare_text
            base.same(label + ": the text the request builds", build(c["request"], offer, role), c["text"])
        else:
            base.same(label + ": the text in its one form", text(fields), c["text"])
            if role == "founding_status":
                if fields["state"] not in STATES:
                    base.fail("%s: state %r" % (label, fields["state"]))
                if (fields["state"] == "committed") != (fields["identifier"] != ""):
                    base.fail("%s: an identifier is given exactly when committed" % label)
                if (fields["state"] == "prepared") != (fields["expires_at"] != ""):
                    base.fail("%s: an expiry is given exactly when prepared" % label)
        pub = public_key(bytes.fromhex(v["seeds"][c["signer"]]))
        sig = base.qb64_raw("0B", c["signature"], 64)
        if not base.ed25519_verify(pub, sig, c["text"].encode("utf-8")):
            base.fail("%s: the signature is not the %s key's" % (label, c["signer"]))
    if "D" + base.b64url(b"\x00" + public_key(bytes.fromhex(v["seeds"]["machine"])))[1:] != offer["public_key"]:
        base.fail("the offered key is not the machine seed's")
    base.same("the offer binding", binding(v["offer_binding"]), v["offer_binding"]["binding"])
    if base.failures:
        sys.exit(1)
    print("founding exchange vectors: %d texts and the offer binding agree" % len(v["cases"]))


if __name__ == "__main__":
    main()
