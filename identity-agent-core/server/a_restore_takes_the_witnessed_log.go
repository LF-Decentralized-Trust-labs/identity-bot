package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"identity-agent-core/drivers"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// A restore takes the identity's key history from its witnesses, as ADR-061
// section 10 has a recovery do: it reads the witnessed log, verifies it, stops
// on duplicity, and installs it. The archive supplies the data and the seed;
// the witnesses supply the key history. A backup made before the old machine's
// last events is still a backup of the identity: its data is from its own
// date, and its key history is brought up to the witnessed tip, from which the
// restore's own rotation is then made.

// witnessedLog is what the witnesses showed of an identity's log.
type witnessedLog struct {
	// beyond are the witnessed events after the log held here, in order, each
	// a verified record (published bytes and controller signatures).
	beyond []map[string]interface{}
	// noWitnesses is that the log names none.
	noWitnesses bool
}

// takeTheWitnessedLog reads aid's log from the witnesses held names, and
// answers what they hold beyond held.
//
// Every copy a witness serves is verified as a signed key log of aid before
// any of it is believed. Two validly signed different events at one place
// (between held and a copy, between two copies, or a conflicting event a
// witness kept) are duplicity, and so is an establishment event beyond held
// whose key none of seeds derives at its generation: somebody other than this
// identity's holder holds, or held, its keys. Either refuses, with both
// events. seeds empty skips the second check (the key is held elsewhere).
//
// Enough witnesses must answer holding the log: of the n the log names with a
// threshold of t, n-t+1, so that at least one witness that receipted the
// newest event is among them however the others are blocked. A witness that
// holds nothing does not count, except for a log that is only its inception,
// which no witness may ever have taken.
func (s *CoreServer) takeTheWitnessedLog(aid string, held []store.EventRecord, identity *store.IdentityState, seeds [][]byte) (*witnessedLog, error) {
	presented := ownLogForVerification(held)
	keys := witness.WitnessKeysInForce(presented)
	if len(keys) == 0 {
		return &witnessedLog{noWitnesses: true}, nil
	}
	copies := witness.ReadWitnessCopies(nil, witness.BootstrapPool(), aid, presented, keys)

	needed := len(keys) - witnessThresholdOfHeld(held) + 1
	if needed < 1 {
		needed = 1
	}
	if needed > len(keys) {
		needed = len(keys)
	}
	wait := recovery.WaitingForWitnesses{For: "history", Named: len(keys), Needed: needed}
	empty := 0
	var longest []map[string]interface{}
	for _, c := range copies {
		switch {
		case c.Unlocated:
			wait.Unlocated = append(wait.Unlocated, c.Key)
			continue
		case c.Err != "":
			wait.Unreached = append(wait.Unreached, c.Key)
			continue
		}
		if rival := witness.SignedRival(presented, c.Conflicting); rival != nil {
			return nil, duplicityAt(presented, rival, "a witness holds a validly signed second event at a place of this identity's log")
		}
		if c.State.SN < 0 || len(c.Log) == 0 {
			empty++
			continue
		}
		copied, why := verifiedCopy(aid, c.Log)
		if copied == nil {
			wait.Unreached = append(wait.Unreached, c.Key+" ("+why+")")
			continue
		}
		wait.Answered++
		for _, other := range [][]map[string]interface{}{presented, longest} {
			if d := firstDifference(other, copied); d >= 0 {
				return nil, duplicityAt(other, copied[d], "two validly signed different events stand at one place of this identity's log")
			}
		}
		if len(copied) > len(longest) {
			longest = copied
		}
	}
	firstRestore := len(held) == 1 && wait.Answered == 0 && empty >= needed
	if wait.Answered < needed && !firstRestore {
		wait.Reason = fmt.Sprintf("%d of the %d witnesses this identity names answered holding its key log, "+
			"and %d must, so that one that holds its newest event is among them", wait.Answered, wait.Named, needed)
		if len(wait.Unlocated) > 0 {
			wait.Reason += fmt.Sprintf(". No address is known for %s: this Identity Agent finds witnesses only "+
				"in the registry it was given, so those cannot be asked from here", strings.Join(wait.Unlocated, ", "))
		}
		if len(wait.Unreached) > 0 {
			wait.Reason += fmt.Sprintf(". Not reached: %s", strings.Join(wait.Unreached, ", "))
		}
		wait.Reason += ". Nothing has been restored from what is still to come; ask again when they can be reached"
		return nil, &recovery.ErrWaitingForWitnesses{WaitingForWitnesses: wait}
	}

	out := &witnessedLog{}
	if len(longest) > len(presented) {
		out.beyond = longest[len(presented):]
	}
	if len(seeds) > 0 && identity != nil {
		if err := s.keysAreThisSeeds(identity, out.beyond, seeds); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// keysAreThisSeeds refuses, as duplicity, an establishment event among beyond
// whose key none of seeds derives at its generation: the identity's next
// generation after the one held, then the next. The derivation is the
// signer's own (identitySigningSeedFrom).
func (s *CoreServer) keysAreThisSeeds(identity *store.IdentityState, beyond []map[string]interface{}, seeds [][]byte) error {
	gen := identity.KeyGeneration
	for _, rec := range beyond {
		ev := eventOf(rec)
		if !ev.establishment() {
			continue
		}
		gen++
		at := store.IdentityState{DerivationIndex: identity.DerivationIndex, KeyGeneration: gen, PublicKey: ev.key()}
		ours := false
		for _, seed := range seeds {
			if len(seed) > 0 {
				if _, err := identitySigningSeedFrom(&at, seed); err == nil {
					ours = true
					break
				}
			}
		}
		if !ours {
			return &recovery.ErrDuplicitousHistory{Duplicity: recovery.Duplicity{At: ev.sn(), Rival: ev.raw,
				Why: "an establishment event of this identity's witnessed log names a key its seed does not " +
					"make, so somebody other than its holder holds, or held, its keys"}}
		}
	}
	return nil
}

// checkTheWitnessedLogBeforeARestore is takeTheWitnessedLog before anything
// is written, against the archive's log, and says what it would install.
func (s *CoreServer) checkTheWitnessedLogBeforeARestore(in recovery.WitnessCheck) (*recovery.BeyondBackup, string, error) {
	if len(in.Archived) == 0 {
		return nil, "", nil
	}
	seeds := in.Seeds
	if in.Identity == nil || in.Identity.HandedOver {
		seeds = nil
	}
	got, err := s.takeTheWitnessedLog(in.AID, in.Archived, in.Identity, seeds)
	if err != nil {
		return nil, "", err
	}
	if got.noWitnesses {
		return nil, "This identity names no witnesses, so nothing outside this machine records its key log: " +
			"the restore's rotation is made and held here only.", nil
	}
	return beyondOf(got.beyond, len(in.Archived)), "", nil
}

// adoptTheWitnessedLog reads the witnessed log again after the import and
// installs what it holds beyond the restored log: each event as published and
// signed, and the identity's record moved to the witnessed tip (its key, next
// key commitment, generation and event count). Asked again, it finds nothing
// beyond and installs nothing.
func (s *CoreServer) adoptTheWitnessedLog(aid string) (*recovery.BeyondBackup, error) {
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		return nil, fmt.Errorf("the restored identity cannot be read: %w", err)
	}
	held, err := s.DataStore.GetEvents(aid)
	if err != nil || len(held) == 0 {
		return nil, fmt.Errorf("the restored key log cannot be read: %v", err)
	}
	var seeds [][]byte
	if !identity.HandedOver {
		if root, rerr := secureenclave.LoadRootSeed(s.DataDir); rerr == nil {
			if _, kerr := identitySigningSeedFrom(identity, root); kerr == nil {
				seeds = [][]byte{root}
			}
		}
	}
	got, err := s.takeTheWitnessedLog(aid, held, identity, seeds)
	if err != nil || len(got.beyond) == 0 {
		return nil, err
	}
	for _, rec := range got.beyond {
		ev := eventOf(rec)
		sigs := drivers.RecordSignatures(rec)
		record := store.EventRecord{AID: aid, SequenceNumber: ev.sn(), EventType: ev.T, EventJSON: ev.raw,
			RawBytesB64: base64.StdEncoding.EncodeToString([]byte(ev.raw)), Signatures: sigs}
		if len(sigs) > 0 {
			record.CesrSignature = sigs[0]
		}
		if ev.establishment() {
			record.PublicKey, record.NextKeyDigest = ev.key(), ev.nextDigest()
			identity.KeyGeneration++
			identity.PublicKey, identity.NextKeyDigest = record.PublicKey, record.NextKeyDigest
		}
		if err := s.DataStore.SaveEvent(record); err != nil {
			return nil, fmt.Errorf("install the witnessed event %d: %w", ev.sn(), err)
		}
		identity.EventCount = ev.sn() + 1
	}
	if err := s.DataStore.SaveIdentity(*identity); err != nil {
		return nil, fmt.Errorf("move the identity to the witnessed tip: %w", err)
	}
	return beyondOf(got.beyond, len(held)), nil
}

// beyondOf counts what the witnessed log holds after the first held events.
func beyondOf(beyond []map[string]interface{}, held int) *recovery.BeyondBackup {
	out := &recovery.BeyondBackup{Events: len(beyond), WitnessedTip: held - 1 + len(beyond)}
	for _, rec := range beyond {
		if eventOf(rec).establishment() {
			out.Establishment++
		} else {
			out.Interactions++
		}
	}
	return out
}

// verifiedCopy is a witness's served copy as verified records, or nil and why.
func verifiedCopy(aid string, served []map[string]interface{}) ([]map[string]interface{}, string) {
	rebuilt, ok := drivers.RecordsFromVerifiedBytes(served)
	if !ok || len(rebuilt) == 0 {
		return nil, "its copy carries no signed bytes"
	}
	if _, why := witness.VerifySignedLog(aid, rebuilt); why != "" {
		return nil, why
	}
	return rebuilt, ""
}

// firstDifference is the first place both logs hold different events, or -1.
func firstDifference(a, b []map[string]interface{}) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if witness.EventDigestOf(a[i]) != witness.EventDigestOf(b[i]) {
			return i
		}
	}
	return -1
}

// duplicityAt is the refusal naming the event log holds at rival's place and
// rival.
func duplicityAt(log []map[string]interface{}, rival map[string]interface{}, why string) error {
	ev := eventOf(rival)
	d := recovery.Duplicity{At: ev.sn(), Rival: ev.raw, Why: why}
	if at := ev.sn(); at >= 0 && at < len(log) {
		d.Held = eventOf(log[at]).raw
	}
	return &recovery.ErrDuplicitousHistory{Duplicity: d}
}

// witnessThresholdOfHeld is the witness threshold (bt) of held's last
// establishment event, read as thresholdOf reads one, and at least 1.
func witnessThresholdOfHeld(held []store.EventRecord) int {
	for i := len(held) - 1; i >= 0; i-- {
		var body map[string]interface{}
		if json.Unmarshal([]byte(held[i].EventJSON), &body) != nil {
			continue
		}
		switch body["t"] {
		case "icp", "rot", "dip", "drt":
			if n := thresholdOf(body["bt"]); n >= 1 {
				return n
			}
			return 1
		}
	}
	return 1
}

// keyEvent is a record's event as published.
type keyEvent struct {
	raw string
	T   string   `json:"t"`
	S   string   `json:"s"`
	K   []string `json:"k"`
	N   []string `json:"n"`
}

func eventOf(rec map[string]interface{}) keyEvent {
	var ev keyEvent
	if b64, _ := rec["raw_bytes_b64"].(string); b64 != "" {
		if raw, err := drivers.DecodeRawBytes(b64); err == nil {
			ev.raw = string(raw)
			_ = json.Unmarshal(raw, &ev)
		}
	}
	return ev
}

func (e keyEvent) sn() int {
	n, err := strconv.ParseInt(e.S, 16, 32)
	if err != nil {
		return -1
	}
	return int(n)
}

func (e keyEvent) establishment() bool {
	return e.T == "icp" || e.T == "rot" || e.T == "dip" || e.T == "drt"
}

func (e keyEvent) key() string {
	if len(e.K) == 0 {
		return ""
	}
	return e.K[0]
}

func (e keyEvent) nextDigest() string {
	if len(e.N) == 0 {
		return ""
	}
	return e.N[0]
}
