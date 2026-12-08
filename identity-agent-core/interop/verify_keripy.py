"""Judge the logs identity-agent-core produces with keripy's own validator.

Cases come from server/key_events_keripy_judges_test.go (see its header), and
from server/keripy_judges_a_log_test.go, which writes {"set": ..., "cases": [...]}
for an organisation's logs and runs this itself (as does
server/the_owners_rotation_vectors_test.go for the published vectors): each
is a whole signed key log as one CESR stream, plus any witness receipts. Every
case is given to a fresh Kevery in a single parse, so keripy finds each message
boundary itself, then the escrows are drained (a witnessed event waits there
for its receipts). A case passes only if keripy ends at the log's last event.

    python3 -I interop/verify_keripy.py /tmp/cases.json     # needs keri==1.3.6

Each case is also judged once more with one character of its last signature
changed, and that copy must be refused, so a run shows the judge can say no.

Exit status is non-zero if keripy refuses anything, accepts a broken copy, or
runs a version other than the one this is meant for. Modelled on keri-go's interop/verify_interop.py
(judge_stream), which it does not copy: see interop/README.md.
"""

import base64
import importlib.metadata
import json
import sys
import tempfile

from keri.core import eventing, parsing, serdering
from keri.db import basing

KERIPY = "1.3.6"

# Every shape the test writes. A file missing one, from a filtered or failed
# run, is refused rather than judged on what is left.
EXPECTED = {
    "core/founding",
    "core/rotation",
    "core/interaction",
    "core/recovery-stored-log",
    "core/recovery-superseding",
    "core/move-to-a-new-phrase",
    "core/witnessed-founding",
    "core/owner-log-anchoring",
    "core/break-glass-old-root",
    "core/break-glass-new-root",
    "core/break-glass-superseding-old-root",
    "core/break-glass-full-new-root",
}


def d(b64):
    return base64.b64decode(b64)


# The cases server/keripy_judges_a_log_test.go writes of an organisation's
# logs: those its machine and its owners' devices make, and those the rules
# say nobody can make ("refused": keripy must not end at the last event).
EXPECTED_ORGANISATION = {
    "organisation/founding",
    "organisation/machine-rotates-alone",
    "organisation/routine-machine-key",
    "organisation/routine-machine-key-machine-alone",
    "organisation/routine-machine-key-owner-alone",
    "organisation/two-of-two",
    "organisation/two-of-two-one-owner",
    "organisation/one-of-two-an-owner-carried",
    "organisation/the-carried-owner-rotates-later",
    "organisation/one-of-two-a-carried-pair-altered",
    "organisation/the-carried-owner-rotates-after-the-owners-rotation",
    "organisation/the-altered-owner-cannot-rotate",
    "organisation/two-of-three",
    "organisation/replacement-two-of-three-an-owner-carried",
    "organisation/replacement-one-owner-below-the-threshold",
    "organisation/removing-an-owner",
    "organisation/removing-an-earlier-owner",
    "organisation/hand-over",
    "organisation/machine-signs-after-a-hand-over",
    "organisation/restore-an-owner-carried",
}

# The one case server/a_machine_is_replaced_through_real_witnesses_and_phones_test.go
# writes: a rotation the owners signed taking the place of an interaction a
# lost machine signed, as a real witness holds it.
EXPECTED_SUPERSEDING = {"organisation/replacement-supersedes-an-interaction"}

# The cases server/the_owners_rotation_vectors_test.go publishes in
# owners-rotation-vectors.json: logs built from published seeds, with no
# witnesses, so keripy judges every controller signature and both thresholds.
EXPECTED_OWNERS_ROTATION = {
    "owners-rotation/founding",
    "owners-rotation/an-owner-brought-in",
    "owners-rotation/an-owner-carried-forward",
    "owners-rotation/the-carried-owner-rotates-later",
    "owners-rotation/an-earlier-owner-removed",
    "owners-rotation/a-carried-key-does-not-count",
    "owners-rotation/an-earlier-owner-removed-signed-at-the-new-place",
    "owners-rotation/a-weight-with-no-key",
    "owners-rotation/a-second-rotation-at-a-taken-place",
    "owners-rotation/handed-over-both-sign",
    "owners-rotation/handed-over-one-signature",
    "owners-rotation/handed-over-an-owner-carried",
    "owners-rotation/handed-over-three-of-four-weights-past-one",
}

# Logs keri-go refuses and keripy accepts, judged as keripy judges them
# (server/the_owners_rotation_vectors_test.go): a key listed twice in one event.
EXPECTED_KERI_GO_ALONE_REFUSES = {"keri-go-alone-refuses/a-key-listed-twice"}

# The case server/an_owner_who_reveals_a_key_binds_the_pair_listed_for_them_test.go
# writes: a rotation the machine and one owner alone can make valid, giving
# another owner's place to a pair that owner never bound, which only the
# owners' devices refuse.
EXPECTED_A_REVEALED_OWNER = {"a-revealed-owner/machine-and-founder"}

SETS = {"core": EXPECTED, "organisation": EXPECTED_ORGANISATION, "organisation-superseding": EXPECTED_SUPERSEDING,
        "owners-rotation": EXPECTED_OWNERS_ROTATION, "keri-go-alone-refuses": EXPECTED_KERI_GO_ALONE_REFUSES,
        "a-revealed-owner": EXPECTED_A_REVEALED_OWNER}


def judge(case):
    # A fresh database per case, so one log cannot lend another its state.
    with tempfile.TemporaryDirectory() as tmp, basing.openDB(name="x3", temp=True, headDirPath=tmp) as db:
        local = None
        if case.get("judge_is_a_witness"):
            # keripy plays a witness the inception names, given the log as
            # its controller hands it over (local): it checks every
            # controller signature and both thresholds, and waives only the
            # count of other witnesses' receipts, which the log does not carry.
            first = serdering.SerderKERI(raw=d(case["message_b64"]))
            for wit in first.ked.get("b", []):
                db.prefixes.add(wit)
            local = True
        kvy = eventing.Kevery(db=db, lax=True, local=True)
        parsing.Parser(kvy=kvy).parse(ims=bytearray(d(case["message_b64"])), local=local)
        for extra in case.get("extra_b64") or []:
            parsing.Parser(kvy=kvy).parse(ims=bytearray(d(extra)))
        kvy.processEscrows()
        last = serdering.SerderKERI(raw=d(case["event_b64"]))
        kever = kvy.kevers.get(last.pre)
        if kever is None:
            return False, "nothing was established"
        if kever.serder.said != last.said:
            return False, f"keripy stopped at sn={kever.sn} {kever.serder.said}, the log ends at {last.said}"
        return True, f"sn={kever.sn}"


def tampered(case):
    """The same case with one character of its last signature changed."""
    stream = bytearray(d(case["message_b64"]))
    i = len(stream) - 5  # inside the last event's last signature
    stream[i] = ord("A") if stream[i] != ord("A") else ord("B")
    return dict(case, message_b64=base64.b64encode(bytes(stream)).decode())


def main(path):
    have = importlib.metadata.version("keri")
    if have != KERIPY:
        print(f"keripy {have} is installed, this judges against {KERIPY}")
        return 2
    with open(path) as f:
        cases = json.load(f)
    expected = EXPECTED
    if isinstance(cases, dict):  # {"set": ..., "cases": [...]}
        expected, cases = SETS[cases["set"]], cases["cases"]
    labels = {c["label"] for c in cases}
    if labels != expected or len(cases) != len(expected):
        print(f"the file does not hold the expected cases: missing {sorted(expected - labels)}, "
              f"unexpected {sorted(labels - expected)}, {len(cases)} cases")
        return 1
    refused = 0
    for case in cases:
        try:
            ok, detail = judge(case)
        except Exception as exc:  # noqa: BLE001 - report, never mask
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        if case.get("refused"):
            # A log the rules say nobody can make: keripy must not end at it.
            print(f"  {'refused ' if not ok else 'ACCEPTED'} {case['label']:34} {detail}")
            refused += ok
            continue
        print(f"  {'accepted' if ok else 'REFUSED '} {case['label']:34} {detail}")
        refused += not ok
        # A judge that accepts everything proves nothing: the same log with a
        # broken signature must be refused.
        try:
            still, _ = judge(tampered(case))
        except Exception:  # noqa: BLE001 - an exception is a refusal
            still = False
        if still:
            print(f"  ACCEPTED {case['label'] + ' with a broken signature':34} the judge cannot say no")
            refused += 1
    print(f"\nkeripy {have}: {len(cases) - refused} judged as the case says, {refused} not, out of {len(cases)}")
    return 1 if refused or not cases else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
