package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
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

// takeTheWitnessedLog reads aid's log from its witnesses and answers what the
// history they hold has beyond held, combined as ADR-061 section 9 combines
// copies:
//
//	"Duplicity: two verified copies hold establishment events with different
//	digests at the same s." / "A prefix is consistent." / "Quorum: among
//	copies with no duplicity between them, the app takes the longest chain of
//	establishment events that copies from enough witnesses to meet bt hold,
//	then the longest run of interactions after it."
//
// Each next establishment event is counted against the witnesses in force,
// and their threshold, after the last one taken: a rotation after the backup
// may have changed them, and witnesses it adds are asked then. An
// establishment event some copy holds beyond the chain taken, that too few
// witnesses hold, stops the restore until enough do ("so does an
// establishment event any copy holds after the one chosen that too few
// witnesses hold"). Every copy is verified as a signed key log of aid before
// any of it is believed.
//
// Refused as duplicity: two validly signed different events at one place where
// neither is a rotation (two establishment events, or two interactions: two
// signed histories), a conflicting event a witness kept, or a taken
// establishment event whose key none of seeds derives at its generation. A
// rotation in one copy where another holds an interaction is not duplicity
// (section 9); where it replaces an interaction the backup holds, the restore
// is refused, since it would have to drop what it restores. Refused too: a
// taken establishment event that carries an owner seal, since ownership
// changed after the backup and the machine would obey the owner the backup
// names (ADR-032, ADR-087 decision 3).
//
// Enough witnesses must answer holding the log: of the n the backup's log
// names with a threshold of t, n-t+1, so that one that receipted its newest
// event answers however the others are blocked. A witness counts only where it
// confirms what it holds now (readTheWitnessedLog). A witness holding nothing
// does not count, except for a log that is only its inception. Where the
// witnesses that can be located are too few ever to reach that number, the
// restore is refused for good rather than asked again.
func (s *CoreServer) takeTheWitnessedLog(aid string, held []store.EventRecord, identity *store.IdentityState, seeds [][]byte) (*witnessedLog, error) {
	out, err := s.readTheWitnessedLog(aid, ownLogForVerification(held), witnessThresholdOfHeld(held), len(held))
	if err != nil || out.noWitnesses {
		return out, err
	}
	if at, ok := theOwnersChangeBeyond(ownLogForVerification(held), out.beyond); ok {
		return nil, &recovery.ErrOwnershipChangedSinceBackup{At: eventOf(out.beyond[at]).sn(), Digest: witness.EventDigestOf(out.beyond[at])}
	}
	if len(seeds) > 0 && identity != nil {
		if err := s.keysAreThisSeeds(identity, out.beyond, seeds); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// readTheWitnessedLog is takeTheWitnessedLog's reading and combining of the
// witnesses' copies, from presented (a verified log of aid, held records long,
// whose witness threshold is heldThreshold), with none of its judgements about
// what the events beyond say.
//
// A witness counts, as one that answered, only where it confirms its signed
// notice with a tip it signs over a nonce made for the question (ADR-061
// section 9), and as one that holds an establishment event only up to the event
// it confirmed: whoever is between this Identity Agent and a witness can block
// it, and a notice that witness signed earlier is no answer from it now. What it
// did not confirm of a copy is still judged beside the others, because the
// identity signed it: it can show that there is more, and never that there is
// not.
//
// Where the log is only its inception and no witness states that it holds any
// of it, enough witnesses that answer afresh with nothing are an answer: the
// founding is taken for one that no witness has yet.
func (s *CoreServer) readTheWitnessedLog(aid string, presented []map[string]interface{}, heldThreshold, held int) (*witnessedLog, error) {
	return s.readTheWitnessedLogAs(aid, presented, heldThreshold, held, false)
}

// readTheWitnessedLogForAdmission is readTheWitnessedLog where a witness
// holding nothing never counts, not even for a log that is only its inception,
// and a copy that its witness did not confirm is not judged at all, so that an
// earlier one passed on by somebody else stops no machine. It is for judging
// whether the log kept here is level with the witnesses while this Identity
// Agent runs on it.
func (s *CoreServer) readTheWitnessedLogForAdmission(aid string, presented []map[string]interface{}, heldThreshold, held int) (*witnessedLog, error) {
	return s.readTheWitnessedLogAs(aid, presented, heldThreshold, held, true)
}

// readTheWitnessedLogAs is readTheWitnessedLog, or, for admission,
// readTheWitnessedLogForAdmission.
func (s *CoreServer) readTheWitnessedLogAs(aid string, presented []map[string]interface{}, heldThreshold, held int, admission bool) (*witnessedLog, error) {
	keys := witness.WitnessKeysInForce(presented)
	if len(keys) == 0 {
		return &witnessedLog{noWitnesses: true}, nil
	}
	copies := map[string][]map[string]interface{}{}
	// confirmed is, for each witness that counts, the place it confirmed.
	confirmed := map[string]int{}
	asked := map[string]bool{}
	wait := recovery.WaitingForWitnesses{For: "history", Named: len(keys)}
	// empty counts the witnesses that answer afresh with nothing, and taken is
	// that some witness states it holds something.
	empty, taken := 0, false
	var answers []witness.WitnessCopy
	ask := func(keys []string, current []map[string]interface{}) error {
		var unasked []string
		for _, k := range keys {
			if !asked[k] {
				asked[k] = true
				unasked = append(unasked, k)
			}
		}
		for _, c := range witness.ReadWitnessCopies(nil, s.witnessesWithKnownAddresses(), aid, current, unasked) {
			switch {
			case c.Unlocated:
				wait.Unlocated = append(wait.Unlocated, c.Key)
				continue
			case c.Err != "":
				wait.Unreached = append(wait.Unreached, c.Key)
				continue
			}
			if rival := witness.SignedRival(current, c.Conflicting); rival != nil {
				return duplicityAt(current, rival, "a witness holds a validly signed second event at a place of this identity's log")
			}
			answers = append(answers, c)
			const unconfirmed = " (it did not confirm its signed notice with a tip signed over a fresh nonce)"
			if c.State.SN < 0 {
				if c.Fresh {
					empty++
				} else {
					wait.Unreached = append(wait.Unreached, c.Key+unconfirmed)
				}
				continue
			}
			taken = true
			if admission && !c.Fresh {
				wait.Unreached = append(wait.Unreached, c.Key+unconfirmed)
				continue
			}
			served := c.Log
			if !admission && c.Fresh && len(served) == 0 && witness.ServesWhatItStates(c.State, current) {
				// Its copy did not come, and it confirmed that its newest
				// event is one of the log presented, so that is its copy.
				served = current[:c.State.SN+1]
			}
			copied, why := verifiedCopy(aid, served)
			if copied == nil {
				if len(served) == 0 && c.LogErr != "" {
					why = "its copy was not read: " + c.LogErr
				}
				wait.Unreached = append(wait.Unreached, c.Key+" ("+why+")")
				continue
			}
			if !witness.ServesWhatItStates(c.State, copied) {
				wait.Unreached = append(wait.Unreached, c.Key+" (its copy is not the log its signed notice states)")
				continue
			}
			copies[c.Key] = copied
			if c.Fresh {
				confirmed[c.Key] = c.State.SN
			} else {
				wait.Unreached = append(wait.Unreached, c.Key+unconfirmed)
			}
		}
		return nil
	}
	if err := ask(keys, presented); err != nil {
		return nil, err
	}

	wait.Needed = len(keys) - heldThreshold + 1
	if wait.Needed < 1 {
		wait.Needed = 1
	}
	if wait.Needed > len(keys) {
		wait.Needed = len(keys)
	}
	wait.Answered = len(confirmed)
	untaken := !admission && held == 1 && !taken && empty >= wait.Needed
	if wait.Answered < wait.Needed && !untaken {
		err := tooFewAnswered(wait)
		if admission && !slices.ContainsFunc(answers, func(c witness.WitnessCopy) bool { return showsMoreOrOther(aid, presented, c) }) {
			err = &errTooFewWitnessesAnswered{err}
		}
		return nil, err
	}

	if err := judgedAll(presented, copies); err != nil {
		return nil, err
	}

	// The establishment chain a threshold of witnesses holds, then the
	// interactions after it.
	current := presented
	for {
		inForce := witness.WitnessKeysInForce(current)
		if err := ask(inForce, current); err != nil {
			return nil, err
		}
		bt := witnessThresholdOfRecords(current)
		next, holders, from := nextEstablishment(current, copies, confirmed, inForce)
		if next < 0 {
			break
		}
		if holders < bt {
			wait.Reason = fmt.Sprintf("a witness holds an establishment event at %d of this identity's key log that "+
				"%d of the %d witnesses then in force hold, and %d must, to say whether it is in force. "+
				"Nothing has been restored yet; ask again when more of them hold it", next, holders, len(inForce), bt)
			return nil, &recovery.ErrWaitingForWitnesses{WaitingForWitnesses: wait}
		}
		current = from[:next+1]
	}
	// Witnesses a rotation taken added were asked as it was taken.
	if err := judgedAll(presented, copies); err != nil {
		return nil, err
	}
	for _, c := range copies {
		if len(c) > len(current) && consistentPrefix(current, c) {
			run := len(current)
			for run < len(c) && !eventOf(c[run]).establishment() {
				run++
			}
			if run > len(current) {
				current = c[:run]
			}
		}
	}

	out := &witnessedLog{}
	if len(current) > len(presented) {
		out.beyond = current[len(presented):]
	}
	return out, nil
}

// witnessesWithKnownAddresses is where a witness is looked for by its key: the
// same places this Identity Agent sends its key events to, so that a contact
// that witnesses the identity is read as it is written to.
func (s *CoreServer) witnessesWithKnownAddresses() []witness.BootstrapWitness {
	if s.WitnessService == nil {
		return witness.FindableWitnesses()
	}
	return s.WitnessService.KnownAddresses()
}

// tooFewAnswered is the wait for witnesses to answer, or, where the witnesses
// that can be located are too few ever to answer in enough number, the
// refusal for good.
func tooFewAnswered(wait recovery.WaitingForWitnesses) error {
	wait.Reason = fmt.Sprintf("%d of the %d witnesses this identity names answered holding its key log, "+
		"and %d must, so that one that holds its newest event is among them", wait.Answered, wait.Named, wait.Needed)
	if len(wait.Unlocated) > 0 {
		wait.Reason += fmt.Sprintf(". No address is known for %s: this Identity Agent finds witnesses only "+
			"in the registry it was given, so those cannot be asked from here", strings.Join(wait.Unlocated, ", "))
	}
	if len(wait.Unreached) > 0 {
		wait.Reason += fmt.Sprintf(". Not reached: %s", strings.Join(wait.Unreached, ", "))
	}
	if wait.Named-len(wait.Unlocated) < wait.Needed {
		wait.Reason += ". Too few of them can be found ever to answer in enough number, so this restore cannot " +
			"finish here. Abandon it on this device, which removes what it wrote, and restore where those " +
			"witnesses can be found"
		return &recovery.ErrRestoreCannotFinish{WaitingForWitnesses: wait}
	}
	wait.Reason += ". Nothing has been restored from what is still to come; ask again when they can be reached"
	return &recovery.ErrWaitingForWitnesses{WaitingForWitnesses: wait}
}

// judgedAll judges the backup's log and every copy against each other.
func judgedAll(presented []map[string]interface{}, copies map[string][]map[string]interface{}) error {
	all := [][]map[string]interface{}{presented}
	for _, c := range copies {
		all = append(all, c)
	}
	for i := range all {
		for j := i + 1; j < len(all); j++ {
			if err := judgedTogether(all[i], all[j], i == 0, len(presented)); err != nil {
				return err
			}
		}
	}
	return nil
}

// judgedTogether refuses two logs that disagree at a place as section 9 and
// KERI judge it: two establishment events, or two interactions, are two
// signed histories. A rotation where the other holds an interaction is a
// recovery and not duplicity, unless the interaction is one the backup holds
// (backupFirst, below held): the restore would have to drop it.
func judgedTogether(a, b []map[string]interface{}, backupFirst bool, held int) error {
	d := firstDifference(a, b)
	if d < 0 {
		return nil
	}
	ea, eb := eventOf(a[d]), eventOf(b[d])
	if ea.establishment() == eb.establishment() {
		return duplicityAt(a, b[d], "two validly signed different events stand at one place of this identity's key log")
	}
	if backupFirst && d < held {
		return &recovery.ErrDuplicitousHistory{Duplicity: recovery.Duplicity{At: d, Held: ea.raw, Rival: eb.raw,
			Why: "a recovery rotation made after this backup replaces events the backup holds; this restore " +
				"does not drop restored events, so it cannot take that history"}}
	}
	return nil
}

// consistentPrefix is whether c holds every event of current at its place.
func consistentPrefix(current, c []map[string]interface{}) bool {
	if len(c) < len(current) {
		return false
	}
	return firstDifference(current, c) < 0
}

// nextEstablishment is the first establishment event after current that a
// copy consistent with current holds, how many of inForce confirmed that they
// hold that very event at that place, and a copy holding it. -1 where no copy
// holds one.
func nextEstablishment(current []map[string]interface{}, copies map[string][]map[string]interface{}, confirmed map[string]int, inForce []string) (int, int, []map[string]interface{}) {
	at, digest := -1, ""
	var from []map[string]interface{}
	for _, c := range copies {
		if !consistentPrefix(current, c) {
			continue
		}
		for i := len(current); i < len(c); i++ {
			if eventOf(c[i]).establishment() {
				if at < 0 || i < at {
					at, digest, from = i, witness.EventDigestOf(c[i]), c
				}
				break
			}
		}
	}
	if at < 0 {
		return -1, 0, nil
	}
	holders := 0
	for _, k := range inForce {
		upTo, ok := confirmed[k]
		if c := copies[k]; ok && at <= upTo && len(c) > at && witness.EventDigestOf(c[at]) == digest &&
			firstDifference(from[:at], c[:at]) < 0 {
			holders++
		}
	}
	return at, holders, from
}

// theOwnersChangeBeyond is the place in beyond of the first establishment
// event that names owners other than those the log before it names, in the
// same order. Every establishment event of an organisation names its owners
// again (ADR-087 Amendment 6, rule 7), so naming the same ones is no change.
// A log that names no owners and an event that names some is a change too.
func theOwnersChangeBeyond(before, beyond []map[string]interface{}) (int, bool) {
	fieldsOf := func(rec map[string]interface{}) map[string]interface{} {
		var fields map[string]interface{}
		_ = json.Unmarshal([]byte(eventOf(rec).raw), &fields)
		return fields
	}
	var kel []map[string]interface{}
	for _, rec := range before {
		kel = append(kel, fieldsOf(rec))
	}
	owners, err := drivers.OwnersFromKEL(kel)
	if err != nil {
		owners = nil
	}
	for i, rec := range beyond {
		named, found, err := drivers.OwnerSetFromEvent(fieldsOf(rec))
		if err != nil || (found && !slices.Equal(named, owners)) {
			return i, true
		}
	}
	return 0, false
}

// witnessThresholdOfRecords is witnessThresholdOfHeld for verified records.
func witnessThresholdOfRecords(records []map[string]interface{}) int {
	for i := len(records) - 1; i >= 0; i-- {
		ev := eventOf(records[i])
		if !ev.establishment() {
			continue
		}
		var body map[string]interface{}
		if json.Unmarshal([]byte(ev.raw), &body) == nil {
			if n := thresholdOf(body["bt"]); n >= 1 {
				return n
			}
		}
		return 1
	}
	return 1
}

// keysAreThisSeeds refuses, as duplicity, an establishment event among beyond
// whose key none of seeds derives at its generation: the identity's next
// generation after the one held, then the next. The derivation is the
// signer's own (identitySigningSeedFrom).
//
// An organisation's owners change its keys (ADR-087 Amendment 6): a rotation
// that names its owners may keep the machine's key in force (a ceremony), so
// the generation held is tried before the next one, and one that lists no key
// this seed makes was made by the owners, who moved the keys away from this
// seed (a hand-over, or another machine named). That is keys moved, not
// duplicity: the verified log holds it only with the owners' signatures.
func (s *CoreServer) keysAreThisSeeds(identity *store.IdentityState, beyond []map[string]interface{}, seeds [][]byte) error {
	gen := identity.KeyGeneration
	// handedOverAt is the place of a rotation beyond the backup that named the
	// seed's next key beside keys the seed does not make, where no rotation
	// since has named the seed's keys alone again.
	handedOverAt := -1
	for _, rec := range beyond {
		ev := eventOf(rec)
		if !ev.establishment() {
			continue
		}
		byOwners := eventNamesOwners(ev.raw)
		// The identity's own key path, its founding salt included: a key
		// derived at its index without the salt is not one it holds.
		ours := false
		tries := []int{gen + 1}
		if byOwners {
			tries = []int{gen, gen + 1}
		}
		for _, g := range tries {
			at := store.IdentityState{DerivationIndex: identity.DerivationIndex, FoundingSalt: identity.FoundingSalt,
				KeyGeneration: g, PublicKey: ev.placeZeroKey()}
			for _, seed := range seeds {
				if seedMakesKey(&at, seed) {
					ours = true
					break
				}
			}
			// Or this machine's own new key, from a restore of this
			// archive begun before: through the salt it made.
			if !ours && g == identity.KeyGeneration+1 {
				ours = s.theRestoredSaltMakesWith(identity, ev.placeZeroKey(), seeds)
			}
			if ours {
				gen = g
				break
			}
		}
		if !ours {
			gen++
		}
		if !ours && byOwners {
			// The owners listed no key of this seed's: they moved the keys.
			return &recovery.ErrKeysMovedSinceBackup{At: ev.sn()}
		}
		if ours {
			// The post-quantum key the seed committed beside its classical
			// one (ADR-061) is the seed's too: only keys it does not make
			// count.
			switch other := keysNoSeedMakes(identity, gen, ev.K, seeds); {
			case other > 0 && handedOverAt < 0:
				handedOverAt = ev.sn()
			case other == 0:
				handedOverAt = -1
			}
		}
		if !ours && handedOverAt >= 0 {
			// The log moved the keys from this seed's to others, by a
			// rotation the seed's next key signed, after the backup. Who
			// holds the others is not checked here.
			return &recovery.ErrKeysMovedSinceBackup{At: handedOverAt}
		}
		if !ours {
			return &recovery.ErrDuplicitousHistory{Duplicity: recovery.Duplicity{At: ev.sn(), Rival: ev.raw,
				Why: "an establishment event of this identity's witnessed log names a key its seed does not " +
					"make, so somebody other than its holder holds, or held, its keys"}}
		}
	}
	return nil
}

// eventNamesOwners reports whether the event raw names at least one owner by
// an owner seal: an organisation's rotation by its owners.
func eventNamesOwners(raw string) bool {
	var fields map[string]interface{}
	if json.Unmarshal([]byte(raw), &fields) != nil {
		return false
	}
	owners, found, err := drivers.OwnerSetFromEvent(fields)
	return err == nil && found && len(owners) > 0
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
	if err != nil {
		return nil, fmt.Errorf("the restored identity cannot be read: %w", err)
	}
	if identity == nil {
		return nil, recovery.ErrIdentityNotHeld
	}
	held, err := s.DataStore.GetEvents(aid)
	if err != nil {
		return nil, fmt.Errorf("the restored key log cannot be read: %w", err)
	}
	if len(held) == 0 {
		return nil, fmt.Errorf("this device holds no key log of the restored identity %s", aid)
	}
	var seeds [][]byte
	if !identity.HandedOver {
		if root, rerr := secureenclave.LoadRootSeed(s.DataDir); rerr == nil && seedMakesKey(identity, root) {
			seeds = [][]byte{root}
		}
	}
	got, err := s.takeTheWitnessedLog(aid, held, identity, seeds)
	if err != nil || len(got.beyond) == 0 {
		return nil, err
	}
	for _, rec := range got.beyond {
		if err := s.recordWhatAnEventRevokes(aid, []byte(eventOf(rec).raw)); err != nil {
			return nil, err
		}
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
			record.PublicKey, record.NextKeyDigest = ev.signingKey(), ev.nextDigest()
			// A key this machine made through its own salt moves the
			// record to that salt as well.
			if !s.moveToTheRestoredSalt(identity, record.PublicKey) {
				identity.KeyGeneration++
			}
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
	beyond := beyondOf(got.beyond, len(held))
	beyond.NotOnThisDevice = s.anchorsNotOnThisDevice(got.beyond)
	return beyond, nil
}

// anchorsNotOnThisDevice lists each anchor of the installed events that no
// restored record matches. An event seal is matched where it names a
// credential this device holds; nothing else is restored with the key events.
func (s *CoreServer) anchorsNotOnThisDevice(beyond []map[string]interface{}) []recovery.AdoptedAnchor {
	var out []recovery.AdoptedAnchor
	for _, rec := range beyond {
		ev := eventOf(rec)
		for _, a := range ev.A {
			anchor := recovery.AdoptedAnchor{SN: ev.sn(), Event: witness.EventDigestOf(rec), Kind: "data"}
			var seal struct {
				I string `json:"i"`
				D string `json:"d"`
			}
			var asMap map[string]interface{}
			_ = json.Unmarshal(a, &asMap)
			switch {
			case asMap != nil && iacrypto.IsKeysetSeal(asMap):
				anchor.Kind = "messaging keys"
			case json.Unmarshal(a, &seal) == nil && seal.I != "" && seal.D != "":
				anchor.Kind, anchor.Names = "event seal", seal.I+" "+seal.D
				if s.holdsCredential(seal.I) || s.holdsCredential(seal.D) {
					continue
				}
			}
			out = append(out, anchor)
		}
	}
	return out
}

func (s *CoreServer) holdsCredential(said string) bool {
	c, err := s.DataStore.GetCredential(said)
	return err == nil && c != nil
}

// beyondOf counts what the witnessed log holds after the first held events.
func beyondOf(beyond []map[string]interface{}, held int) *recovery.BeyondBackup {
	out := &recovery.BeyondBackup{Events: len(beyond), WitnessedTip: held - 1 + len(beyond)}
	for _, rec := range beyond {
		out.Last = witness.EventDigestOf(rec)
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
	return witness.VerifiedCopy(aid, served)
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
	T   string            `json:"t"`
	S   string            `json:"s"`
	K   []string          `json:"k"`
	N   []string          `json:"n"`
	A   []json.RawMessage `json:"a"`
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

// placeZeroKey is the key the event lists first. It is read by place on
// purpose, as the place this machine's own key takes whenever an
// organisation's log lists it (ADR-087 Amendment 6), to ask whether a seed
// makes it. It is never stored or served as the identity's key: signingKey is.
func (e keyEvent) placeZeroKey() string {
	if len(e.K) == 0 {
		return ""
	}
	return e.K[0]
}

// signingKey is the key that signs for the identity by this event's keys and
// threshold, or empty where no one key does (after a hand-over).
func (e keyEvent) signingKey() string {
	return drivers.SigningKeyOfRaw([]byte(e.raw))
}

// nextDigest is the classical next-key commitment: n's first digest. ADR-061
// section 6 fixes the order, n = [classical next, post-quantum next], and the
// core writes it so (postQuantumPreRotationAt). A digest does not say what it
// is a digest of, so the order is what tells them apart; ownRotationKeys
// checks this digest against the key the seed derives before any rotation is
// made from it, so a log that broke the order is refused there, not rotated.
func (e keyEvent) nextDigest() string {
	if len(e.N) == 0 {
		return ""
	}
	return e.N[0]
}

// seedMakesKey is whether seed makes identity's key in force at its index and
// generation, by the signer's own derivation (identitySigningSeedFrom), the
// keys compared as key bytes, whatever spelling the event used.
func seedMakesKey(identity *store.IdentityState, seed []byte) bool {
	if len(seed) == 0 || identity.PublicKey == "" {
		return false
	}
	at := *identity
	at.PublicKey = ""
	derived, err := identitySigningSeedFrom(&at, seed)
	if err != nil {
		return false
	}
	pub := ed25519.NewKeyFromSeed(derived).Public().(ed25519.PublicKey)
	same, _, _, err := recovery.PublicKeysEqual(identity.PublicKey, recovery.NormalizePublicKeyB64(pub))
	return err == nil && same
}

// keysNoSeedMakes counts the keys of an establishment event at generation gen
// of the identity's own path that none of seeds makes: neither the classical
// key of gen nor the post-quantum key committed beside it at gen-1.
func keysNoSeedMakes(identity *store.IdentityState, gen int, keys []string, seeds [][]byte) int {
	path := backup.OwnKeyPath{Index: identity.DerivationIndex, Salt: identity.FoundingSalt}
	var postQuantum []string
	if gen > 0 {
		for _, seed := range seeds {
			pqSeed, err := path.PostQuantumSeed(seed, gen-1)
			if err != nil {
				continue
			}
			if pq, err := iacrypto.PostQuantumNextKeyFromSeed(pqSeed); err == nil {
				postQuantum = append(postQuantum, pq.Verkey)
				clear(pq.Seed)
			}
			clear(pqSeed)
		}
	}
	other := 0
	for _, k := range keys {
		if slices.Contains(postQuantum, k) {
			continue
		}
		at := store.IdentityState{DerivationIndex: identity.DerivationIndex, FoundingSalt: identity.FoundingSalt,
			KeyGeneration: gen, PublicKey: k}
		own := false
		for _, seed := range seeds {
			if seedMakesKey(&at, seed) {
				own = true
				break
			}
		}
		if !own {
			other++
		}
	}
	return other
}
