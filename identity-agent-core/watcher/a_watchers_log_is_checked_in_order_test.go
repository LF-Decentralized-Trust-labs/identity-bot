package watcher

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
)

// oneKeyLog is a log one key signs, being built as messages.
type oneKeyLog struct {
	t         *testing.T
	by        keri.Signer
	pub, next string
	aid, last string
	messages  [][]byte
}

func newOneKeyLog(t *testing.T, commitsTo ...string) *oneKeyLog {
	t.Helper()
	by, err := keri.GenerateSigner(true)
	if err != nil {
		t.Fatal(err)
	}
	l := &oneKeyLog{t: t, by: by}
	l.pub, _ = by.PublicKey()
	l.next, _ = keri.NextDigest(l.pub)
	if len(commitsTo) == 0 {
		commitsTo = []string{l.next}
	}
	raw, err := keri.BuildInception(keri.InceptionInput{Keys: []string{l.pub}, NextDigests: commitsTo})
	if err != nil {
		t.Fatal(err)
	}
	l.add(raw, by)
	return l
}

func (l *oneKeyLog) signed(raw []byte, by keri.Signer) []byte {
	l.t.Helper()
	made, err := by.Sign(raw)
	if err != nil {
		l.t.Fatal(err)
	}
	sig, err := keri.EncodeIndexedSignature(made, keri.SamePlace(0))
	if err != nil {
		l.t.Fatal(err)
	}
	m, err := drivers.SignedMessagesFromRecords([]map[string]interface{}{
		{"raw_bytes_b64": base64.StdEncoding.EncodeToString(raw), "cesr_signature": sig}})
	if err != nil {
		l.t.Fatal(err)
	}
	return m[0]
}

func (l *oneKeyLog) add(raw []byte, by keri.Signer) {
	l.t.Helper()
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		l.t.Fatal(err)
	}
	if l.aid == "" {
		l.aid = ev.Identifier
	}
	l.last = ev.SAID
	l.messages = append(l.messages, l.signed(raw, by))
}

func (l *oneKeyLog) rotation(in keri.RotationInput) []byte {
	l.t.Helper()
	in.Prefix, in.PriorSAID, in.SN = l.aid, l.last, len(l.messages)
	in.Keys, in.NextDigests = []string{l.pub}, []string{l.next}
	raw, err := keri.BuildRotation(in)
	if err != nil {
		l.t.Fatal(err)
	}
	return raw
}

func (l *oneKeyLog) interaction(seal string) []byte {
	l.t.Helper()
	in := keri.InteractionInput{Prefix: l.aid, PriorSAID: l.last, SN: len(l.messages)}
	if seal != "" {
		in.Data = append(in.Data, []byte(seal))
	}
	raw, err := keri.BuildInteraction(in)
	if err != nil {
		l.t.Fatal(err)
	}
	return raw
}

// A reason is kept in an alert, so it is short whatever the watcher sent. The
// verdict is the same.
func TestAReasonAWatcherIsFlaggedForIsShort(t *testing.T) {
	const longest = 1000
	l := newOneKeyLog(t)
	raw := string(l.rotation(keri.RotationInput{}))
	// A sequence number that is none, and is quoted in the refusal. Each
	// character is of three bytes, so the cut falls inside one.
	wrong := []byte(strings.Replace(raw, `"s":"1"`, `"s":"`+strings.Repeat("ⅷ", longest)+`"`, 1))
	if _, err := keri.ParseEvent(wrong); err == nil || len(err.Error()) < longest {
		t.Fatalf("the refusal is short by itself: %.200v", err)
	}
	for where, served := range map[string]*WatcherLog{
		"in its log": {Messages: [][]byte{l.messages[0], l.signed(wrong, l.by)}},
		"as a rival": {Messages: l.messages, Rival: [][]byte{l.signed(wrong, l.by)}},
	} {
		p := judgeWatcherLog(l.aid, l.messages, served)
		if p.Kind != proofWatcherFaulty || p.Code == "" {
			t.Errorf("%s: judged %s, code %q", where, p.Kind, p.Code)
		}
		if len(p.Reason) == 0 || len(p.Reason) > longest+len("…") || !utf8.ValidString(p.Reason) {
			t.Errorf("%s: a reason of %d bytes", where, len(p.Reason))
		}
	}
}

// A log whose witness lists hold more names than are checked says nothing about
// who shows it. With any other fault beside it, the log is wrong as well.
func TestALogTooLongToJudgeIsNoFaultOfTheWatcher(t *testing.T) {
	many, wrong := keri.Fault{Kind: keri.FaultTooManyWitnessNames}, keri.Fault{Kind: keri.FaultSAIDMismatch}
	for _, c := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("unreadable"), false},
		{&keri.ValidationError{Faults: []keri.Fault{many}}, true},
		{fmt.Errorf("event 7: %w", &keri.ValidationError{Faults: []keri.Fault{many}}), true},
		{&keri.ValidationError{Faults: []keri.Fault{wrong}}, false},
		{&keri.ValidationError{Faults: []keri.Fault{many, wrong}}, false},
	} {
		if got := tooLongToJudge(c.err); got != c.want {
			t.Errorf("%v: %v, want %v", c.err, got, c.want)
		}
	}
}

// A watcher's log is checked up to the first event the identity did not sign,
// and no further: what the events after it hold costs nothing.
func TestAWatchersLogIsCheckedNoFurtherThanItsFirstWrongEvent(t *testing.T) {
	names := make([]string, 200)
	for i := range names {
		w, err := keri.GenerateSigner(false)
		if err != nil {
			t.Fatal(err)
		}
		names[i], _ = w.PublicKey()
	}
	one := 1
	identity, stranger := newOneKeyLog(t), newOneKeyLog(t)
	for name, c := range map[string]struct {
		log  *oneKeyLog // what the watcher serves goes on from this one
		code string
	}{
		"a rotation the identity did not sign": {identity, FaultLogDoesNotVerify},
		"the log of another identity":          {newOneKeyLog(t), FaultWrongIdentity},
	} {
		t.Run(name, func(t *testing.T) {
			presented := identity.messages[:1:1]
			served := *c.log
			served.messages = served.messages[:1:1]
			by := served.by
			if served.aid == identity.aid {
				by = stranger.by
			}
			served.add(served.rotation(keri.RotationInput{Adds: names, Toad: &one}), by)
			cost := func(rotations int) float64 {
				for len(served.messages) < 2+rotations {
					served.add(served.rotation(keri.RotationInput{PriorWitnesses: names, Toad: &one}), served.by)
				}
				return testing.AllocsPerRun(1, func() {
					p := judgeWatcherLog(identity.aid, presented, &WatcherLog{Messages: served.messages})
					if p.Kind != proofWatcherFaulty || p.Code != c.code {
						t.Fatalf("judged %s, code %q, want %q: %s", p.Kind, p.Code, c.code, p.Reason)
					}
				})
			}
			few, many := cost(10), cost(1010)
			if each := (many - few) / 1000; each > 1 {
				t.Fatalf("%.0f allocations for each event after the wrong one", each)
			}
		})
	}
}

// An event that lists keys or witnesses shorter than any in CESR, or more fields
// than any event has, is refused once, and not for each of them: in the log a
// watcher serves and among the rivals it kept.
func TestAWatchersEventThatCannotBeOneIsRefusedOnce(t *testing.T) {
	l := newOneKeyLog(t)
	raw := l.rotation(keri.RotationInput{})
	resized := func(made string) []byte {
		t.Helper()
		size := strings.Index(made, "KERI10JSON") + len("KERI10JSON")
		made = made[:size] + fmt.Sprintf("%06x", len(made)) + made[size+6:]
		said, err := keri.ComputeSAID([]byte(made))
		if err != nil {
			t.Fatal(err)
		}
		ev, err := keri.ParseEvent([]byte(made))
		if err != nil {
			t.Fatal(err)
		}
		return l.signed([]byte(strings.Replace(made, ev.SAID, said, 1)), l.by)
	}
	// With n empty names in place of what field lists, or n fields without a
	// name, its size and digest stated anew.
	with := func(field string, n int) []byte {
		t.Helper()
		if field == "" {
			return resized(string(raw[:len(raw)-1]) + strings.Repeat(`,"":0`, n) + "}")
		}
		at := bytes.Index(raw, []byte(`"`+field+`":[`)) + len(field) + 4
		end := at + bytes.IndexByte(raw[at:], ']')
		return resized(string(raw[:at]) + strings.TrimSuffix(strings.Repeat(`"",`, n), ",") + string(raw[end:]))
	}
	founding := l.messages[:1:1]
	for _, field := range []string{"k", "br", "ba", ""} {
		// keri-go refuses one too, so the verdict is the same.
		if _, err := keri.ValidateSignedKEL([][]byte{founding[0], with(field, 1)}); err == nil {
			t.Fatalf("%q: an event with one of them verifies", field)
		}
		for where, served := range map[string]func([]byte) *WatcherLog{
			"in its log": func(m []byte) *WatcherLog { return &WatcherLog{Messages: [][]byte{founding[0], m}} },
			"as a rival": func(m []byte) *WatcherLog { return &WatcherLog{Messages: founding, Rival: [][]byte{m}} },
		} {
			// Each is read, in a few allocations. A reason for each takes more.
			cost := func(n int) float64 {
				log := served(with(field, n))
				return testing.AllocsPerRun(1, func() {
					if p := judgeWatcherLog(l.aid, founding, log); p.Kind != proofWatcherFaulty || len(p.Reason) > 1000 {
						t.Fatalf("%q %s: judged %s, with a reason of %d bytes", field, where, p.Kind, len(p.Reason))
					}
				})
			}
			few, many := cost(100), cost(10_100)
			if each := (many - few) / 10_000; each > 3 {
				t.Errorf("%q %s: %.1f allocations for each", field, where, each)
			}
		}
	}
}

// An identity whose next keys are committed to by a digest that is none has a
// log that verifies, and two histories of it are proven like any other's.
func TestTwoHistoriesAreProvenWhateverTheLogCommitsTo(t *testing.T) {
	l := newOneKeyLog(t, "none")
	ours := l.signed(l.interaction(""), l.by)
	theirs := l.signed(l.interaction(`{"d":"another"}`), l.by)
	p := judgeWatcherLog(l.aid, [][]byte{l.messages[0], ours}, &WatcherLog{Messages: [][]byte{l.messages[0], theirs}})
	if p.Kind != proofFork {
		t.Fatalf("judged %s: %s", p.Kind, p.Reason)
	}
}
