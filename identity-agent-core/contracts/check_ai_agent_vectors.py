#!/usr/bin/env python3
"""An independent check of the AI-agent vector files, written without Go.

Everything here is rebuilt from the prose in agent-body.schema.json and
agent-message.schema.json, not from the Go code: the strings a body signs, the
keys digest, the nonce and key-size rules, the grades, the
countersigned message's fields and the hash that chains entries. If this script
and the vector files ever disagree, the prose no longer says what the code does.

It checks bytes and digests, and signatures only where a vector is about one
(a tier stripped from a signed ask): there it verifies Ed25519 itself, below.
Every other signature the Go tests verify.

Run: python3 check_ai_agent_vectors.py <body-vectors.json | message-vectors.json>
Needs the blake3 module (pip install blake3).
"""
import base64
import datetime
import json
import os
import sys

import blake3

HERE = os.path.dirname(os.path.abspath(__file__))
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
failures = []


def fail(what):
    failures.append(what)
    print("MISMATCH " + what)


def same(what, got, want):
    if got != want:
        fail("%s:\n  python %r\n  file   %r" % (what, got, want))


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def unb64url(s):
    """Unpadded base64url, read only in its one canonical string, as the Go
    code reads it: the base64url alphabet alone and zero spare bits in the last
    character. Python's decoder discards spare bits and, without validation,
    characters outside the alphabet, so it is checked by re-encoding."""
    if any(c not in B64URL for c in s) or len(s) % 4 == 1:
        raise ValueError("%r is not unpadded base64url" % s)
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64url(raw) != s:
        raise ValueError("%r is not the canonical base64url of its bytes" % s)
    return raw


def qb64_raw(code, s, size):
    """The size raw bytes of a fixed-size qb64 value under code, read only in its
    canonical string: exactly the right length, base64url, and zero lead bytes.
    The lead bytes are (3 - size % 3) % 3 zero bytes in front of the value; the
    code stands in for the first len(code) % 4 characters they produce."""
    lead = (3 - size % 3) % 3
    stood = len(code) % 4
    if not s.startswith(code) or len(s) != len(code) - stood + (lead + size) // 3 * 4:
        raise ValueError("%r is not a %d-byte %s value" % (s, size, code))
    padded = unb64url("A" * stood + s[len(code):])
    if len(padded) != lead + size or any(padded[:lead]):
        raise ValueError("%r is not in canonical qb64" % s)
    return padded[lead:]


def digest(data):
    """Blake3-256 as CESR qb64 with code E: one zero lead byte, then the code
    replaces the first base64 character."""
    return "E" + b64url(b"\x00" + blake3.blake3(data).digest())[1:]


# ── Ed25519 verification (RFC 8032, section 5.1.7), for the one vector that
# needs it. Plain integers, so the script needs nothing beyond blake3. ────────

import hashlib

_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, -1, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _recover_x(y, sign):
    x2 = (y * y - 1) * pow(_D * y * y + 1, -1, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _I % _P
    if (x * x - x2) % _P:
        raise ValueError("not a point")
    if x & 1 != sign:
        x = _P - x
    return x


def _add(a, b):
    (x1, y1), (x2, y2) = a, b
    t = _D * x1 * x2 * y1 * y2 % _P
    return ((x1 * y2 + x2 * y1) * pow(1 + t, -1, _P) % _P,
            (y1 * y2 + x1 * x2) * pow(1 - t, -1, _P) % _P)


def _mul(k, pt):
    r = (0, 1)
    while k:
        if k & 1:
            r = _add(r, pt)
        pt = _add(pt, pt)
        k >>= 1
    return r


def _point(raw):
    if len(raw) != 32:
        raise ValueError("a point is 32 bytes")
    n = int.from_bytes(raw, "little")
    y = n & ((1 << 255) - 1)
    if y >= _P:
        raise ValueError("not canonical")
    return (_recover_x(y, n >> 255), y)


def ed25519_verify(pub, sig, msg):
    if len(sig) != 64:
        return False
    try:
        a, r = _point(pub), _point(sig[:32])
    except ValueError:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _L
    base = (_recover_x(4 * pow(5, -1, _P) % _P, 0), 4 * pow(5, -1, _P) % _P)
    return _mul(s, base) == _add(r, _mul(k, a))


def lines(*fields):
    return "\n".join(fields)


# ── agent-body.schema.json ────────────────────────────────────────────────


def check_body(v):
    k = v["keys"]
    same("keys host", k["host"], v["host"])
    same("keys verkey", k["verkey"], v["verkey"])
    same("host and verkey are the same key", v["host"][1:], v["verkey"][1:])
    sizes = (("x25519", 32), ("mlkem768", 1184), ("ed25519", 32), ("mldsa65", 1952))
    for name, size in sizes:
        same("%s size" % name, len(unb64url(k[name])), size)
    refused_keys = v["refused_keys"]
    same("refused key count", len(refused_keys), len(sizes))
    for r in refused_keys:
        wrong = [name for name, size in sizes if len(unb64url(r["keys"][name])) != size]
        if len(wrong) != 1:
            fail("%s has %d keys of the wrong size, not one" % (r["name"], len(wrong)))
    keys_digest = digest(lines("IA-BODY-KEYS-V1", k["host"], k["verkey"], k["x25519"], k["mlkem768"],
                               k["ed25519"], k["mldsa65"]).encode())
    same("keys_digest", keys_digest, v["keys_digest"])

    required = ("url", "ia", "d", "agent", "secret")
    for e in v["enrolments"]:
        same(e["name"] + " prefix", e["encoded"][:8], "iabody1.")
        same(e["name"] + " fields", json.loads(unb64url(e["encoded"][8:])), e["fields"])
    for r in v["refused_enrolments"]:
        refused = False
        try:
            if not r["encoded"].startswith("iabody1."):
                raise ValueError
            f = json.loads(unb64url(r["encoded"][8:]))
            refused = f.get("v") != 1 or any(not f.get(x) for x in required)
        except Exception:
            refused = True
        if not refused:
            fail("%s is not refused by the prose's rules" % r["name"])

    first = v["enrolments"][0]["fields"]
    for r in v["enrol_requests"]:
        signed = lines("IA-BODY-ENROL-V1", first["ia"], first["agent"], first["secret"], r["nonce"], k["host"],
                       k["verkey"], keys_digest, r["claimed_grade"], r["platform"], r["placement"])
        same(r["name"] + " signed", signed, r["signed"])
        q = r["request"]
        for field, want in (("secret", first["secret"]), ("agent", first["agent"]), ("keys", k), ("nonce", r["nonce"]),
                            ("claimed_grade", r["claimed_grade"]), ("platform", r["platform"]),
                            ("placement", r["placement"])):
            same("%s request %s" % (r["name"], field), q[field], want)
        if len(q["nonce"]) < 16:
            fail(r["name"] + " carries a nonce under 16 characters")
    same("sealed enrolment sender", v["sealed_enrolment"]["sender"], k)

    for r in v["signed_requests"]:
        h = r["headers"]
        signed = lines("IA-BODY-REQ-V3", h.get("X-IA-Body-For", ""), h.get("X-IA-Body-Host", ""), r["method"].upper(),
                       r["target"], h.get("X-IA-Body-Timestamp", ""), h.get("X-IA-Body-Nonce", ""),
                       digest(r["body"].encode()), h.get("X-Work-Item", ""), h.get("X-Reason", ""),
                       h.get("X-IA-Session", ""))
        same(r["name"] + " signed", signed, r["signed"])
        if len(h.get("X-IA-Body-Nonce", "")) < 16:
            fail(r["name"] + " carries a nonce under 16 characters")
    approve_required = ("ia", "agent", "host", "verkey", "signature")
    for r in v["approval_requests"]:
        signed = lines("IA-BODY-APPROVE-V1", first["ia"], first["agent"], k["host"], k["verkey"], r["nonce"])
        same(r["name"] + " signed", signed, r["signed"])
        q = r["request"]
        for field, want in (("v", 1), ("ia", first["ia"]), ("agent", first["agent"]), ("host", k["host"]),
                            ("verkey", k["verkey"]), ("nonce", r["nonce"])):
            same("%s request %s" % (r["name"], field), q[field], want)
        if not r["encoded"].startswith("iaapprove1."):
            fail(r["name"] + " does not start iaapprove1.")
        same(r["name"] + " encoded", json.loads(unb64url(r["encoded"][11:])), q)
    for r in v["refused_approvals"]:
        try:
            if not r["encoded"].startswith("iaapprove1."):
                raise ValueError
            f = json.loads(unb64url(r["encoded"][11:]))
            refused = (f.get("v") != 1 or any(not f.get(x) for x in approve_required)
                       or len(f.get("nonce", "")) < 16)
        except Exception:
            refused = True
        if not refused:
            fail("%s is not refused by the prose's rules" % r["name"])

    for n in v["refused_nonces"]:
        if len(n) >= 16:
            fail("refused nonce %r is 16 characters or more" % n)

    order = ["software", "hardware-asserted", "hardware-attested", "attested-runtime"]
    for g in v["grades"]:
        c = g["claimed"]
        if c in ("software", "hardware-asserted"):
            want = (c, False)
        elif c in order:
            want = ("hardware-asserted", True)
        else:
            want = ("software", c != "")
        same("grade for %r" % c, (g["grade"], g["clamped"]), want)

    p = v["p256"]
    for name, sig, low in (("signature", p["signature"], True), ("refused_signature", p["refused_signature"], False)):
        same("p256 %s code" % name, sig[:2], "0I")
        raw = qb64_raw("0I", sig, 64)
        s = int.from_bytes(raw[32:], "big")
        if (s <= P256_N // 2) != low:
            fail("p256 %s is %s-s" % (name, "high" if low else "low"))
    return len(v["enrol_requests"]) + len(v["signed_requests"]) + len(v["approval_requests"])


# ── agent-message.schema.json ─────────────────────────────────────────────


def statement_bytes(s):
    b = s.get("brain", {})
    tier = s.get("tier", "")
    return lines("IA-AGENT-MSG-V2" if tier else "IA-AGENT-MSG-V1", s.get("conversation", ""), s["kind"], s["from"], s["to"], s.get("in_reply_to", ""),
                 s["body_hash"], b.get("provider", ""), b.get("model", ""), b.get("session", ""),
                 b.get("run_hash", ""), s["host"], s["host_nonce"], s["host_time"], s["body_credential"],
                 *([tier] if tier else []))


def statement_refused(s):

    # A close, a reopen and a raise of the turn limit address nobody and act on
    # no message; every other kind names who it is to.
    control = s.get("kind") in ("close", "reopen", "limit")
    req = ("kind", "from", "body_hash", "host", "host_nonce", "host_time", "body_credential") + (() if control else ("to",))
    if any(not s.get(x) for x in req):
        return True
    if control and (s.get("to") or s.get("in_reply_to")):
        return True
    # An ask that acts on no message opens a conversation and names none; any
    # other statement names its conversation, and a message it acts on.
    opens = s["kind"] == "ask" and not s.get("in_reply_to")
    if opens == bool(s.get("conversation")):
        return True
    vals = [s.get(x, "") for x in req + ("to", "conversation", "in_reply_to", "tier")] + list(s.get("brain", {}).values())
    if any("\n" in x or "\r" in x for x in vals):
        return True
    if s["kind"] not in ("ask", "reply", "receipt", "failure", "progress", "addendum", "close", "reopen", "limit") or not (s.get("in_reply_to") or opens or control):
        return True
    if s.get("tier") and (s["tier"] not in ("quick", "standard", "deep") or s["kind"] != "ask"):
        return True
    if len(s["host_nonce"]) < 16:
        return True
    try:
        datetime.datetime.fromisoformat(s["host_time"].replace("Z", "+00:00"))
    except ValueError:
        return True
    return False


MAX_OPENINGS_PER_HOUR = 60


def opening_allowed(constraints, to):
    """An AI agent opens a conversation only under a grant that names, outright,
    whom it may open toward and how many conversations it may open per hour:
    a missing constraint is not leave to open toward anyone."""
    send = constraints.get("agent.message.send")
    opn = constraints.get("agent.message.open")
    if not isinstance(send, dict) or not isinstance(opn, dict):
        return False
    names = send.get("to")
    if not isinstance(names, list) or not any(isinstance(x, str) and x == to for x in names):
        return False
    n = opn.get("per_hour")
    return isinstance(n, (int, float)) and not isinstance(n, bool) and 1 <= n <= MAX_OPENINGS_PER_HOUR and n == int(n)


def jwm_of(env):
    return json.loads(unb64url(env["plaintext"]), object_pairs_hook=lambda kv: kv)


def check_message(v):
    for s in v["statements"]:
        st = s["statement"]
        same(s["name"] + " body_hash", digest(s["body"].encode()), st["body_hash"])
        same(s["name"] + " host", st["host"], v["host"])
        same(s["name"] + " signed", statement_bytes(st), s["signed"])
        if statement_refused(st):
            fail(s["name"] + " breaks a rule in the prose")
    for r in v["refused_statements"]:
        if not statement_refused(r["statement"]):
            fail(r["name"] + " is not refused by the prose's rules")

    if not v.get("opening_grants"):
        fail("there are no vectors for the grants an opening needs")
    for g in v.get("opening_grants", []):
        same(g["name"], opening_allowed(g["constraints"], g["to"]), g["allowed"])

    # A reader that does not know tiers rebuilds the V1 string from a tiered
    # ask, which is not what was signed: the signature must fail on it, and
    # hold once the tier is put back (so the failure is the tier's and not a
    # fault in this verifier).
    verkey = qb64_raw("D", v["verkey"], 32)
    if not v.get("tier_stripped"):
        fail("there is no vector for a tier stripped from a signed ask")
    for s in v.get("tier_stripped", []):
        st = s["statement"]
        same(s["name"] + " body_hash", digest(s["body"].encode()), st["body_hash"])
        if st.get("tier"):
            fail(s["name"] + " still has its tier")
        sig = qb64_raw("0B", s["signature"], 64)
        if ed25519_verify(verkey, sig, statement_bytes(st).encode()):
            fail(s["name"] + ": a reader without tiers accepts the signature")
        if not ed25519_verify(verkey, sig, statement_bytes(dict(st, tier=s["tier_removed"])).encode()):
            fail(s["name"] + ": the signature does not hold with the tier put back")
    for s in v["statements"]:
        if not ed25519_verify(verkey, qb64_raw("0B", s["signature"], 64), s["signed"].encode()):
            fail(s["name"] + " signature does not verify")

    me = v["countersigner"]["aid"]
    prev = ""
    for i, e in enumerate(v["conversation"]):
        rec, env = e["record"], e["envelope"]
        where = "entry %d" % i
        same(where + " mode", env["mode"], "signed")
        pairs = jwm_of(env)
        same(where + " field order", [k for k, _ in pairs],
             ["id", "type", "from", "to", "created_time", "expires_time", "body"])
        jwm = dict(pairs)
        to = rec["to"][len("person:"):] if rec["to"].startswith("person:") else rec["to"]
        same(where + " id", jwm["id"], rec["message_id"])
        same(where + " type", jwm["type"], "agent-message")
        same(where + " from", jwm["from"], "did:keri:" + me)
        same(where + " to", jwm["to"], ["did:keri:" + to])
        same(where + " created_time", jwm["created_time"], rec["ia_time"])
        same(where + " expires_time", jwm["expires_time"], "")
        same(where + " body", json.loads(json.dumps(dict_deep(jwm["body"]))), rec)
        same(where + " prev_hash", rec["prev_hash"], prev)
        same(where + " body_hash", digest(e["body"].encode()), rec["body_hash"])
        st = rec["statement"]
        for f in ("conversation", "kind", "from", "to", "in_reply_to", "body_hash", "body_credential"):
            same("%s statement %s" % (where, f), st.get(f, ""), rec.get(f, ""))
        h = digest(lines(env["plaintext"], env["ed_sig"], env["mldsa_sig"]).encode())
        same(where + " hash", h, e["hash"])
        prev = h
    for c in v["countersigned_to"]:
        jwm = dict(jwm_of(c["envelope"]))
        rto = c["record_to"]
        # person: names the person, peer:<Identity Agent>/<AI agent> names the
        # Identity Agent (the AI agent is in the body), nobody names the signer.
        if rto.startswith("person:"):
            want = rto[len("person:"):]
        elif rto.startswith("peer:"):
            want = rto[len("peer:"):].split("/")[0]
        else:
            want = rto or me
        same(c["name"] + " addressed to", jwm["to"], ["did:keri:" + want])
    for r in v["refused_entries"]:
        jwm = dict(jwm_of(r["envelope"]))
        if jwm["id"] == dict_deep(jwm["body"])["message_id"]:
            fail(r["name"] + " is not refused by the prose's rules")
    return len(v["statements"]) + len(v.get("opening_grants", [])) + len(v.get("tier_stripped", [])) + len(v["conversation"]) + len(v["countersigned_to"]) + check_person(v["person"]) + check_standing_order(v)


def is_digest(s):
    try:
        qb64_raw("E", s, 32)
    except ValueError:
        return False
    return True


ORDER_ID = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"


def order_accepted(rec, identity_agent):
    """An entry under a standing order, read as $defs/standing_order says,
    against the Identity Agent the reader trusts."""
    o = rec.get("standing_order")
    if not isinstance(o, dict) or set(o) != {"order_id", "order_version", "order_digest", "due", "approved_by"}:
        return False
    keys = {"message_id", "conversation", "seq", "prev_hash", "ia_time", "kind", "from", "to", "body_hash", "depth",
            "opened_by", "standing_order"}
    if set(rec) != keys or any(v is None for v in list(rec.values()) + list(o.values())):
        return False
    texts = [rec[k] for k in keys - {"seq", "depth", "standing_order"}] + [o[k] for k in set(o) - {"order_version"}]
    if not all(isinstance(t, str) for t in texts):
        return False
    to = rec.get("to", "")
    if rec.get("from") != identity_agent or rec.get("opened_by") != identity_agent:
        return False
    if not to or to == identity_agent or to.startswith(("person:", "peer:")):
        return False
    if type(rec.get("seq")) is not int or rec["seq"] > 9007199254740991 or type(rec.get("depth")) is not int:
        return False
    if rec.get("depth") != 0 or not rec.get("conversation"):
        return False
    if rec.get("kind") == "ask":
        if rec.get("seq") != 1 or rec.get("prev_hash") or not is_digest(rec.get("body_hash")) or rec["body_hash"] == digest(b""):
            return False
    elif rec.get("kind") == "close":
        if rec.get("seq", 0) < 2 or not rec.get("prev_hash") or rec.get("body_hash") != digest(b""):
            return False
    else:
        return False
    if not 1 <= len(o["order_id"]) <= 128 or any(c not in ORDER_ID for c in o["order_id"]):
        return False
    if type(o["order_version"]) is not int or not 1 <= o["order_version"] <= 9007199254740991:
        return False
    if not is_digest(o["order_digest"]) or not is_digest(o["approved_by"]):
        return False
    try:
        due = datetime.datetime.strptime(o["due"], "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return due.strftime("%Y-%m-%dT%H:%M:%SZ") == o["due"]


def check_standing_order(v):
    o = v["standing_order"]
    rec, env, me = o["record"], o["envelope"], o["countersigner"]["aid"]
    pairs = jwm_of(env)
    same("order field order", [k for k, _ in pairs], ["id", "type", "from", "to", "created_time", "expires_time", "body"])
    jwm = dict(pairs)
    same("order from", jwm["from"], "did:keri:" + me)
    same("order to", jwm["to"], ["did:keri:" + rec["to"]])
    same("order body", json.loads(json.dumps(dict_deep(jwm["body"]))), rec)
    same("order body_hash", digest(o["body"].encode()), rec["body_hash"])
    same("order hash", digest(lines(env["plaintext"], env["ed_sig"], env["mldsa_sig"]).encode()), o["hash"])
    if not order_accepted(rec, me):
        fail("the entry under a standing order is refused by the prose's rules")
    if not o["refused"]:
        fail("there are no refused entries under a standing order")
    for r in o["refused"]:
        if order_accepted(r["record"], me):
            fail("an entry under a standing order %s is not refused by the prose's rules" % r["name"])
    close_ = o["close"]
    last, env = close_["record"], close_["envelope"]
    jwm = dict(jwm_of(env))
    same("close body", json.loads(json.dumps(dict_deep(jwm["body"]))), last)
    same("close to", jwm["to"], ["did:keri:" + last["to"]])
    same("close hash", digest(lines(env["plaintext"], env["ed_sig"], env["mldsa_sig"]).encode()), close_["hash"])
    same("close follows", last["prev_hash"], o["hash"])
    same("close order", last["standing_order"], rec["standing_order"])
    same("close recipient", last["to"], rec["to"])
    if not order_accepted(last, me):
        fail("the close under a standing order is refused by the prose's rules")
    if not close_["refused"]:
        fail("there are no refused closes under a standing order")
    for r in close_["refused"]:
        if order_accepted(r["record"], me):
            fail("a close under a standing order %s is not refused by the prose's rules" % r["name"])
    lost = o["body_lost"]
    note, env = lost["record"], lost["envelope"]
    jwm = dict(jwm_of(env))
    same("lost body", json.loads(json.dumps(dict_deep(jwm["body"]))), note)
    same("lost hash", digest(lines(env["plaintext"], env["ed_sig"], env["mldsa_sig"]).encode()), lost["hash"])
    same("lost follows", note["prev_hash"], o["hash"])
    same("lost from and to", (note["from"], note["to"]), (me, me))
    same("lost ask", (note["kind"], note["in_reply_to"], note["outcome"]["entry"], note["outcome"]["state"]),
         ("outcome", rec["message_id"], rec["message_id"], "body-lost"))
    if not note["outcome"].get("reason"):
        fail("a lost computer's note gives its reason")
    if not o["unreadable"]:
        fail("there are no unreadable entries under a standing order")
    for u in o["unreadable"]:
        if order_accepted(json.loads(json.dumps(dict_deep(dict(jwm_of(u["envelope"]))["body"]))), me):
            fail("an entry %s is not refused by the prose's rules" % u["name"])
    return 3 + len(o["refused"]) + len(close_["refused"]) + len(o["unreadable"])


def check_controller_proof(where, proof, request, rec):
    """A controller_proof's request bytes are the ones whose digest the signed
    string's last line names, its second line is the controller, and the
    person_message they hold says what the record says."""
    signed = proof["signed_string"].split("\n")
    same(where + " controller", signed[1], proof["controller"])
    same(where + " request digest", digest(request), signed[-1])
    msg = json.loads(request)
    same(where + " to", msg["to"], rec["to"])
    same(where + " body_hash", digest(msg["body"].encode()), rec["body_hash"])
    same(where + " in_reply_to", msg.get("in_reply_to", ""), rec.get("in_reply_to", ""))
    if msg.get("conversation") and msg["conversation"] != rec["conversation"]:
        fail(where + " names another conversation than the record")


def check_person(p):
    rec, env = p["record"], p["envelope"]
    proof = rec["controller_proof"]
    if "request" in proof or "request_bytes" not in proof:
        fail("person entry: a proof is written with request_bytes, and only that")
    request = base64.b64decode(proof["request_bytes"])
    same("person request_bytes", request, p["request"].encode())
    same("person body_hash", digest(p["body"].encode()), rec["body_hash"])
    check_controller_proof("person", proof, request, rec)
    pairs = jwm_of(env)
    same("person field order", [k for k, _ in pairs], ["id", "type", "from", "to", "created_time", "expires_time", "body"])
    jwm = dict(pairs)
    same("person from", jwm["from"], "did:keri:" + p["countersigner"]["aid"])
    same("person to", jwm["to"], ["did:keri:" + rec["to"]])
    same("person body", json.loads(json.dumps(dict_deep(jwm["body"]))), rec)
    same("person hash", digest(lines(env["plaintext"], env["ed_sig"], env["mldsa_sig"]).encode()), p["hash"])

    # The older form: the request nested as JSON. Read as the prose says: its
    # bytes as they stand in the record, or with the five escapes undone, and
    # whichever has the digest the signed string names.
    jwm_raw = unb64url(p["nested_envelope"]["plaintext"])
    body_raw = json.loads(jwm_raw)["body"]
    if isinstance(body_raw, str):
        body_raw = base64.b64decode(body_raw)
    else:
        body_raw = raw_value(jwm_raw, ["body"])
    nested_raw = raw_value(body_raw, ["controller_proof", "request"])
    nested = json.loads(body_raw)
    signed_digest = nested["controller_proof"]["signed_string"].split("\n")[-1]
    found = [c for c in (nested_raw, unescape_html(nested_raw)) if digest(c) == signed_digest]
    if not found:
        fail("nested entry: neither the request nor it with the escapes undone has the signed digest")
    else:
        same("nested request, as signed", found[0], p["nested_request"].encode())
        check_controller_proof("nested", nested["controller_proof"], found[0], nested)
    return 2


ESCAPES = {b"\\u003c": "<".encode(), b"\\u003e": ">".encode(), b"\\u0026": "&".encode(),
           b"\\u2028": "\u2028".encode(), b"\\u2029": "\u2029".encode()}


def unescape_html(b):
    """The five escapes the prose names, lowercase as the countersigning
    encoder writes them, back to their characters; any other escape, an
    escaped backslash or one the app wrote itself included, is kept whole.
    The Go reader is unescapeHTML in agentmessage/agentmessage.go."""
    out, i = bytearray(), 0
    while i < len(b):
        if b[i:i + 1] != b"\\":
            out += b[i:i + 1]
            i += 1
        elif b[i:i + 6] in ESCAPES:
            out += ESCAPES[b[i:i + 6]]
            i += 6
        else:
            out += b[i:i + 2]
            i += 2
    return bytes(out)


def raw_value(doc, path):
    """The exact bytes of the value at path (object keys) in a JSON document,
    found by scanning it rather than by parsing and re-writing it."""
    def skip_ws(i):
        while doc[i:i + 1] in (b" ", b"\t", b"\n", b"\r"):
            i += 1
        return i

    def end_of(i):
        c = doc[i:i + 1]
        if c == b'"':
            i += 1
            while doc[i:i + 1] != b'"':
                i += 2 if doc[i:i + 1] == b"\\" else 1
            return i + 1
        if c in (b"{", b"["):
            depth = 0
            while True:
                c = doc[i:i + 1]
                if c == b'"':
                    i = end_of(i)
                    continue
                if c in (b"{", b"["):
                    depth += 1
                elif c in (b"}", b"]"):
                    depth -= 1
                    if depth == 0:
                        return i + 1
                i += 1
        while doc[i:i + 1] not in (b",", b"}", b"]", b" ", b"\n", b"\r", b"\t"):
            i += 1
        return i

    start = skip_ws(0)
    for key in path:
        if doc[start:start + 1] != b"{":
            return b""
        i = skip_ws(start + 1)
        while doc[i:i + 1] == b'"':
            k_end = end_of(i)
            k = json.loads(doc[i:k_end])
            i = skip_ws(skip_ws(k_end) + 1)
            v_end = end_of(i)
            if k == key:
                start = i
                break
            i = skip_ws(v_end)
            if doc[i:i + 1] == b",":
                i = skip_ws(i + 1)
        else:
            return b""
    return doc[start:end_of(start)]


def dict_deep(x):
    if isinstance(x, list) and all(isinstance(p, tuple) and len(p) == 2 for p in x) and x:
        return {k: dict_deep(val) for k, val in x}
    if isinstance(x, list):
        return [dict_deep(i) for i in x]
    return x


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1]) as f:
        v = json.load(f)
    if "enrolments" in v:
        n = check_body(v)
    elif "statements" in v:
        n = check_message(v)
    else:
        sys.exit("%s is not a body or message vector file" % sys.argv[1])
    if failures:
        sys.exit(1)
    print("ok: %d vectors" % n)


if __name__ == "__main__":
    main()
