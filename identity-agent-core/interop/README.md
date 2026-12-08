# Does keripy 1.3.6 accept the events this core produces?

keri-go checks its own library calls against keripy. This checks the events
the core produces when an app prepares, signs and commits them.

1. `server/key_events_keripy_judges_test.go` drives `/api/events/prepare` and
   `/api/events/commit` with app-side Ed25519 signatures for: a founding, a
   rotation, interactions, a recovery rotation superseding interactions (the
   stored log, and the replay a verifier that saw the superseded interactions
   would get), a move to a new phrase (two rotations), a founding with two
   witnesses (receipted by the test playing the witnesses), and an owner
   identity's log whose interaction seals the inception of the Identity Agent
   that names it as owner (ADR-087). Each event has the
   app's shape: two next-key digests (the next signing key and a post-quantum
   reserve) with a threshold of one, and the founding anchors a messaging
   keyset. The recovery rotation is committed by `commitRecoveryRotation`, what
   the recovery route calls once its session is found. It lives in `server`
   because the handlers and the test helpers are unexported there.
2. `verify_keripy.py` gives each signed log to keripy as one CESR stream.

```
python3 -m venv kv && kv/bin/pip install keri==1.3.6   # keri needs Python >= 3.12.6
IDENTITY_BOT_INTEROP_OUT=cases.json go test ./server -run 'TestKeripyJudges$'
kv/bin/python -I interop/verify_keripy.py cases.json
```

On Windows the venv's interpreter is `kv\Scripts\python`. The judge refuses a
file that lacks any of the shapes, and requires keripy to refuse a copy of each
log with one signature character changed.

### An organisation's logs, judged while the tests run

`server/keripy_judges_a_log_test.go` hands the same judge the logs an
organisation's machine and its owners' devices make (ADR-087 Amendment 6,
rule 13): a founding, a routine change of the machine's key, two of two, one
of two with an owner carried forward, two of three, a replacement of a machine
with no backup, removing an owner, removing an earlier owner (so the remaining
owner's index and ondex differ), a hand-over and a restore, and a
replacement that supersedes an interaction the lost machine signed. It also
hands it logs nobody should be able to make, marked `refused`: the machine
rotating alone, one owner below the threshold, the machine signing after a
hand-over, and an absent owner's rotation after a present owner altered the
pair it was carried with. These logs carry no witness receipts, so keripy
plays a witness the inception names (`judge_is_a_witness`): it checks every
controller signature and both thresholds and waives only the receipt count.

It also judges the published vectors of how an organisation's owners change
its keys (`server/owners-rotation-vectors.json`, the `owners-rotation` set;
`contracts/owned/owners-rotation.md`), which carry no witnesses.

These run inside `go test` where an interpreter with keri 1.3.6 is found
(`KERIPY_PYTHON=kv/bin/python`, else `python3`), and are skipped otherwise,
or fail under `IA_REQUIRE_INDEPENDENT_CHECK=1`:

```
KERIPY_PYTHON=kv/bin/python go test ./server -run 'TestRule13|TestAMachineIsReplacedThroughARealWitness|TestTheOwnersRotationVectorsHold'
```

The judge is a small version of keri-go's `interop/verify_interop.py`
(`judge_stream`). What could be shared: that judge, published by keri-go as a
module (`python -m keri_go_interop.judge cases.json`) installed from a pinned
keri-go tag, with the case format (label, message_b64, event_b64, extra_b64)
as its documented input, so both repos use one judge.

## The key state notice and the witness location

`make_key_state_notice_vectors.py` has keripy make a short key log (an
inception with two witnesses, a rotation that cuts one and adds another, an
interaction), state its key state, and have a witness sign the `/ksn/{witness}`
reply carrying it and its own `/loc/scheme` reply. The output is
`witnessproto/testdata/keripy_key_state_notice.json`, and
`witnessproto/key_state_notice_keripy_test.go` checks that witnessproto
believes both replies and makes the same record, notice and location byte for
byte, with the same signatures.

```
kv/bin/python -I interop/make_key_state_notice_vectors.py > witnessproto/testdata/keripy_key_state_notice.json
```
