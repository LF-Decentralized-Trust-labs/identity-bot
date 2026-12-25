package watcher

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
)

// oneWitness is the witness threshold of the logs below.
var oneWitness = 1

// aLogPastTheBound is a log one key signs whose last event takes its witness
// lists past the names that are checked (keri.FaultTooManyWitnessNames), and what
// the cases below put beside it. Its lists are of 1<<16 names, so sixteen of
// them are exactly the bound.
type aLogPastTheBound struct {
	*oneKeyLog
	within [][]byte // all but the last event
	over   []byte   // the last event
	names  []string // the list in force after within
}

func newLogPastTheBound(t *testing.T) *aLogPastTheBound {
	t.Helper()
	l := &aLogPastTheBound{oneKeyLog: newOneKeyLog(t)}
	for i := 0; i < 1<<16; i++ {
		l.names = append(l.names, aWitnessName(i))
	}
	l.add(l.rotation(keri.RotationInput{Adds: l.names, Toad: &oneWitness}), l.by)
	for i := 0; i < 15; i++ {
		l.add(l.oneMore(i), l.by)
		l.names = append(l.names[1:len(l.names):len(l.names)], aWitnessName(1<<16+i))
	}
	l.add(l.oneMore(15), l.by)
	n := len(l.messages) - 1
	l.within, l.over = l.messages[:n:n], l.messages[n]
	if _, err := keri.ValidateSignedKEL(l.within); err != nil {
		t.Fatalf("control: the log within the bound: %.300v", err)
	}
	if _, err := keri.ValidateSignedKEL(l.messages); !tooLongToJudge(err) {
		t.Fatalf("control: the log past the bound: %.300v", err)
	}
	return l
}

// aWitnessName is a witness's name, a different one for each i.
func aWitnessName(i int) string {
	seed := make([]byte, ed25519.SeedSize)
	binary.BigEndian.PutUint64(seed, uint64(i))
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	return "B" + base64.RawURLEncoding.EncodeToString(append([]byte{0}, pub...))[1:]
}

// oneMore is a rotation that puts the i-th new name in the place of the first.
func (l *aLogPastTheBound) oneMore(i int) []byte {
	return l.rotation(keri.RotationInput{PriorWitnesses: l.names, Cuts: l.names[:1], Adds: []string{aWitnessName(1<<16 + i)}, Toad: &oneWitness})
}

// another is a second rotation at the place l has come to, which is no recovery
// of the one the longer log holds there.
func (l *aLogPastTheBound) another() []byte {
	l.t.Helper()
	return l.signed(l.rotation(keri.RotationInput{PriorWitnesses: l.names, Toad: &oneWitness,
		Data: []json.RawMessage{json.RawMessage(`{"d":"another"}`)}}), l.by)
}

// at is l as it was before place sn, to make another event there.
func (l *aLogPastTheBound) at(sn int) *aLogPastTheBound {
	l.t.Helper()
	before, err := keri.ValidateSignedKEL(l.messages[:sn])
	if err != nil {
		l.t.Fatal(err)
	}
	c, one := *l, *l.oneKeyLog
	one.messages, one.last = l.messages[:sn:sn], before.State().Digest()
	c.oneKeyLog, c.names = &one, before.State().Witnesses()
	return &c
}

// Two events at one place, each validly signed, are duplicity however long the
// log is that either stands in. The bound on witness names ends the check of a
// log; it does not take back what the events before it prove, and it is no fault
// of the watcher that shows them.
func TestAForkIsProvenHoweverLongALogGrows(t *testing.T) {
	l := newLogPastTheBound(t)
	stranger, err := keri.GenerateSigner(true)
	if err != nil {
		t.Fatal(err)
	}
	last := len(l.within) - 1 // the last place within the bound
	third := l.at(3)
	otherAt3 := append(third.messages[:3:3], third.another())
	before := l.at(last)
	fork := before.another()
	// Two names more where the log has one more and one less: past the bound.
	twoMore := before.rotation(keri.RotationInput{PriorWitnesses: before.names, Toad: &oneWitness,
		Adds: []string{aWitnessName(1 << 20), aWitnessName(1<<20 + 1)}})
	longRival := l.signed(twoMore, l.by)
	forgedAtHeld := l.signed(twoMore, stranger)
	forgedNext := l.signed(l.at(last+1).oneMore(99), stranger)
	with := func(log [][]byte, m []byte) [][]byte { return append(log[:len(log):len(log)], m) }

	for name, c := range map[string]struct {
		presented   [][]byte
		served      WatcherLog
		want        proofKind
		at          int    // the place of the fork
		code        string // of a faulty watcher
		alsoFaulty  bool
		goesOn      int // the events there are to compare with other logs
		tooLongSaid bool
	}{
		"a fork, and the watcher's branch then grows past the bound": {
			presented: otherAt3, served: WatcherLog{Messages: l.messages}, want: proofFork, at: 3},
		"a fork, and the presented branch is as long as a log can be": {
			presented: l.within, served: WatcherLog{Messages: otherAt3}, want: proofFork, at: 3},
		"a fork among the rivals of a log past the bound": {
			presented: l.within, served: WatcherLog{Messages: l.messages, Rival: [][]byte{fork}}, want: proofFork, at: last},
		"a rival past the bound at a held place, then a fork": {
			presented: l.within, served: WatcherLog{Messages: l.within, Rival: [][]byte{longRival, fork}}, want: proofFork, at: last},
		"a rival past the bound at the next place, then a fork": {
			presented: l.within, served: WatcherLog{Messages: l.within, Rival: [][]byte{l.over, fork}}, want: proofFork, at: last},
		"a fork, then a rival past the bound": {
			presented: l.within, served: WatcherLog{Messages: l.within, Rival: [][]byte{fork, longRival}}, want: proofFork, at: last},
		"a rival past the bound alone, at a held place": {
			presented: l.within, served: WatcherLog{Messages: l.within, Rival: [][]byte{longRival}}, want: proofUnprovable, tooLongSaid: true},
		"a rival past the bound alone, at the next place": {
			presented: l.within, served: WatcherLog{Messages: l.within, Rival: [][]byte{l.over}}, want: proofUnprovable, tooLongSaid: true},
		"a rival past the bound beside later events": {
			presented: l.within[:last], served: WatcherLog{Messages: l.within, Rival: [][]byte{longRival}}, want: proofAhead, goesOn: last + 1},
		"a rival past the bound that the watcher forged": {
			presented: l.within, served: WatcherLog{Messages: l.within, Rival: [][]byte{forgedAtHeld}}, want: proofWatcherFaulty, code: FaultEventDoesNotVerify},
		"a forged rival behind one the identity signed": {
			presented: l.within, served: WatcherLog{Messages: l.within, Rival: [][]byte{longRival, forgedAtHeld}}, want: proofWatcherFaulty, code: FaultEventDoesNotVerify},
		"a log that ends in an event past the bound the watcher forged": {
			presented: l.within, served: WatcherLog{Messages: with(l.within, forgedNext)}, want: proofWatcherFaulty, code: FaultLogDoesNotVerify},
		"a forged rival beside a log past the bound": {
			presented: l.within, served: WatcherLog{Messages: l.messages, Rival: [][]byte{forgedAtHeld}}, want: proofUnprovable, alsoFaulty: true, tooLongSaid: true},
		"no fork: the presented log, and one event past the bound": {
			presented: l.within, served: WatcherLog{Messages: l.messages}, want: proofUnprovable, tooLongSaid: true},
		"no fork: the start of the log is presented": {
			presented: l.messages[:3], served: WatcherLog{Messages: l.messages}, want: proofUnprovable, goesOn: last + 1, tooLongSaid: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := judgeWatcherLog(l.aid, c.presented, &c.served)
			if p.Kind != c.want || p.Code != c.code || (p.AlsoFaulty != "") != c.alsoFaulty ||
				len(p.LatestMessages) != c.goesOn || (p.Reason == tooLongReason) != c.tooLongSaid {
				t.Fatalf("judged %s, code %q, also faulty %q, %d messages to go on with: %s",
					p.Kind, p.Code, p.AlsoFaulty, len(p.LatestMessages), p.Reason)
			}
			if c.want != proofFork {
				return
			}
			if p.Evidence == nil || p.Evidence.SequenceNum != c.at {
				t.Fatalf("the evidence is not of place %d: %s", c.at, p.Reason)
			}
			if err := p.Evidence.Reverify(); err != nil {
				t.Fatalf("the evidence does not verify by itself: %v", err)
			}
		})
	}
}

// signedBytesAlone is served records without the parsed fields beside the signed
// bytes, which would take a log of this size past what is read of one.
func signedBytesAlone(records []map[string]interface{}) []map[string]interface{} {
	out := make([]map[string]interface{}, len(records))
	for i, rec := range records {
		out[i] = map[string]interface{}{"raw_bytes_b64": rec["raw_bytes_b64"], "cesr_signature": rec["cesr_signature"]}
	}
	return out
}

// Two watchers hold different branches of what was presented, and one branch has
// grown past the bound. They are compared with each other all the same; without
// a fork, only the log that was checked whole is gone on with.
func TestBranchesOfTwoWatchersAreComparedHoweverLongOneGrows(t *testing.T) {
	l := newLogPastTheBound(t)
	third := l.at(3)
	other := append(third.messages[:3:3], third.another())
	records := func(messages [][]byte) []map[string]interface{} {
		t.Helper()
		recs, ok := drivers.RecordsFromSignedMessages(messages)
		if !ok {
			t.Fatal("the messages do not make records")
		}
		return recs
	}
	for name, c := range map[string]struct {
		second [][]byte
		fork   bool
	}{
		"different branches": {other, true},
		"the same branch":    {l.messages[:4], false},
	} {
		trusted := newTestWatcherKey(1)
		var urls []string
		for _, held := range [][][]byte{l.messages, c.second} {
			w := aWatcherHoldingRecords(t, &trusted, l.aid, records(held))
			w.Alter = signedBytesAlone
			urls = append(urls, w.URL)
		}
		r, err := serviceAsking(t, trusted, urls...).VerifyKel(context.Background(), VerifyKelInput{
			AID: l.aid, KEL: records(l.messages[:3]), Signed: l.messages[:3], SourceType: SourceOOBI})
		if err != nil {
			t.Fatal(err)
		}
		if r.Blocked != c.fork || r.Duplicity() != c.fork || len(r.FlaggedWatchers) != 0 {
			t.Errorf("%s: blocked=%v flagged=%v %s", name, r.Blocked, r.FlaggedWatchers, r.Reason)
		}
		if !c.fork && len(r.Latest) != len(c.second) {
			t.Errorf("%s: gone on with %d events, want the %d of the log checked whole", name, len(r.Latest), len(c.second))
		}
	}
}
