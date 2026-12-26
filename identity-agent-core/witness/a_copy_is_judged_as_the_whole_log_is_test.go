package witness

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
)

// eventLog is a log being built, one event with all its signatures at a time.
type eventLog struct {
	t       *testing.T
	aid     string
	last    string
	sn      int
	records []map[string]interface{}
}

// signs is a key and the places its signature names.
type signs struct {
	key keri.Signer
	at  keri.SignaturePlace
}

// all is every key signing at its own place.
func all(keys ...keri.Signer) []signs {
	out := make([]signs, len(keys))
	for i, k := range keys {
		out[i] = signs{k, keri.SamePlace(i)}
	}
	return out
}

func (l *eventLog) add(raw []byte, err error, by []signs) {
	l.t.Helper()
	if err != nil {
		l.t.Fatal(err)
	}
	sigs := make([]string, len(by))
	for i, s := range by {
		sigs[i] = signAt(l.t, s.key, raw, s.at)
	}
	ev := parsed(l.t, raw)
	if l.aid == "" {
		l.aid = ev.Identifier
	}
	l.last, l.sn = ev.SAID, l.sn+1
	l.records = append(l.records, signedAs(raw, sigs))
}

func signedAs(raw []byte, sigs []string) map[string]interface{} {
	rec := record(raw, sigs[0])
	rec["cesr_signatures"] = sigs
	return rec
}

func (l *eventLog) interact(by []signs, seals ...string) {
	l.t.Helper()
	data := []json.RawMessage{json.RawMessage(fmt.Sprintf(`{"d":"E%d"}`, l.sn))}
	for _, s := range seals {
		data = append(data, json.RawMessage(s))
	}
	raw, err := keri.BuildInteraction(keri.InteractionInput{Prefix: l.aid, PriorSAID: l.last, SN: l.sn, Data: data})
	l.add(raw, err, by)
}

func (l *eventLog) rotate(in keri.RotationInput, by []signs) {
	l.t.Helper()
	in.Prefix, in.PriorSAID, in.SN = l.aid, l.last, l.sn
	raw, err := keri.BuildRotation(in)
	l.add(raw, err, by)
}

func founds(t *testing.T, in keri.InceptionInput, by []signs) *eventLog {
	t.Helper()
	l := &eventLog{t: t}
	raw, err := keri.BuildInception(in)
	l.add(raw, err, by)
	return l
}

func newKeys(t *testing.T, n int) []keri.Signer {
	t.Helper()
	out := make([]keri.Signer, n)
	for i := range out {
		s, err := keri.GenerateSigner(true)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = s
	}
	return out
}

func pubs(t *testing.T, keys ...keri.Signer) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = pub(t, k)
	}
	return out
}

func digests(t *testing.T, keys ...keri.Signer) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = digest(t, k)
	}
	return out
}

// honestLogs is one log of each kind an identity can have.
func honestLogs(t *testing.T) map[string]*eventLog {
	logs := map[string]*eventLog{}
	js := func(s string) json.RawMessage { return json.RawMessage(s) }

	k := newKeys(t, 4)
	one := founds(t, keri.InceptionInput{Keys: pubs(t, k[0]), NextDigests: digests(t, k[1]), Derivation: "self-addressing"}, all(k[0]))
	one.interact(all(k[0]))
	one.rotate(keri.RotationInput{Keys: pubs(t, k[1]), NextDigests: digests(t, k[2])}, all(k[1]))
	one.interact(all(k[1]))
	logs["one key"] = one

	basic := founds(t, keri.InceptionInput{Keys: pubs(t, k[0]), NextDigests: digests(t, k[1])}, all(k[0]))
	basic.rotate(keri.RotationInput{Keys: pubs(t, k[1])}, all(k[1])) // commits to no next key: it ends here
	basic.interact(all(k[1]))
	logs["named by its key, and ended"] = basic

	// Two of three sign; a rotation by the keys at other places than the
	// commitments they open, with a key never committed to.
	n := newKeys(t, 4)
	several := founds(t, keri.InceptionInput{Keys: pubs(t, k[:3]...), NextDigests: digests(t, n[:3]...),
		Isith: js(`"2"`), Nsith: js(`"2"`)}, all(k[:2]...))
	several.interact([]signs{{k[0], keri.SamePlace(0)}, {k[2], keri.SamePlace(2)}})
	several.rotate(keri.RotationInput{Keys: pubs(t, n[2], n[0], n[3]), NextDigests: digests(t, k[0], k[1]),
		Isith: js(`"3"`), Nsith: js(`"1"`)}, []signs{{n[2], keri.SignaturePlace{Index: 0, Ondex: 2}},
		{n[0], keri.SignaturePlace{Index: 1, Ondex: 0}}, {n[3], keri.SignaturePlace{Index: 2, CurrentOnly: true}}})
	several.interact(all(n[2], n[0], n[3]))
	several.rotate(keri.RotationInput{Keys: pubs(t, k[1]), NextDigests: digests(t, k[3])},
		[]signs{{k[1], keri.SignaturePlace{Index: 0, Ondex: 1}}})
	logs["several keys and thresholds"] = several

	weights := founds(t, keri.InceptionInput{Keys: pubs(t, k[:3]...), NextDigests: digests(t, n[:3]...),
		Isith: js(`["1/2","1/2","1/4"]`), Nsith: js(`[["1/2","1/2"],["1"]]`)}, all(k[:3]...))
	weights.interact(all(k[:2]...))
	weights.rotate(keri.RotationInput{Keys: pubs(t, n[:3]...), NextDigests: digests(t, k[:2]...),
		Isith: js(`[["1/2","1/2"],["1"]]`), Nsith: js(`["1/2","1/2"]`)}, all(n[:3]...))
	weights.interact(all(n[:3]...))
	logs["weights"] = weights

	w := witnessesOf(5)
	two, three := 2, 3
	witnessed := founds(t, keri.InceptionInput{Keys: pubs(t, k[0]), NextDigests: digests(t, k[1]),
		Witnesses: w.keys[:3], Toad: &two}, all(k[0]))
	witnessed.rotate(keri.RotationInput{Keys: pubs(t, k[1]), NextDigests: digests(t, k[2]), PriorWitnesses: w.keys[:3],
		Cuts: w.keys[1:2], Adds: w.keys[3:], Toad: &three}, all(k[1]))
	witnessed.interact(all(k[1]))
	logs["witnesses replaced"] = witnessed

	// A key of a kind keri-go reads and verifies nothing under, beside one that signs.
	p, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := iacrypto.MatterFixedQB64("1AAJ", elliptic.MarshalCompressed(elliptic.P256(), p.X, p.Y))
	if err != nil {
		t.Fatal(err)
	}
	fixed, err := keri.GenerateSigner(false)
	if err != nil {
		t.Fatal(err)
	}
	kinds := founds(t, keri.InceptionInput{Keys: []string{pub(t, k[0]), other, pub(t, fixed)}, NextDigests: digests(t, k[1]),
		Isith: js(`"1"`)}, []signs{{k[0], keri.SamePlace(0)}, {fixed, keri.SamePlace(2)}})
	kinds.interact([]signs{{fixed, keri.SamePlace(2)}})
	logs["keys of other kinds"] = kinds

	// A delegated identity, and the log of the one that approves its events.
	approver := founds(t, keri.InceptionInput{Keys: pubs(t, n[0]), NextDigests: digests(t, n[1])}, all(n[0]))
	seal := func(l *eventLog) string {
		return fmt.Sprintf(`{"i":"%s","s":"%x","d":"%s"}`, l.aid, l.sn-1, l.last)
	}
	delegated := &eventLog{t: t}
	raw, err := keri.BuildDelegatedInception(keri.DelegationInput{Delegator: approver.aid, Keys: pubs(t, k[0]), NextDigests: digests(t, k[1])})
	delegated.add(raw, err, all(k[0]))
	approver.interact(all(n[0]), seal(delegated))
	delegated.interact(all(k[0]))
	raw, err = keri.BuildDelegatedRotation(keri.DelegationInput{Prefix: delegated.aid, PriorSAID: delegated.last,
		SN: delegated.sn, Keys: pubs(t, k[1]), NextDigests: digests(t, k[2])})
	delegated.add(raw, err, all(k[1]))
	approver.interact(all(n[0]), seal(delegated))
	approver.rotate(keri.RotationInput{Keys: pubs(t, n[1]), NextDigests: digests(t, n[2])}, all(n[1]))
	logs["delegated"], logs["its approver"] = delegated, approver

	// A recovery rotation takes the place of an interaction, and of the ones
	// after it: the log goes on from there.
	recovered := founds(t, keri.InceptionInput{Keys: pubs(t, k[0]), NextDigests: digests(t, k[1])}, all(k[0]))
	recovered.interact(all(k[0]))
	at := *recovered
	recovered.interact(all(k[0]))
	recovered.interact(all(k[0]))
	replaced := recovered.records[2:4:4]
	at.records = at.records[:2:2]
	at.rotate(keri.RotationInput{Keys: pubs(t, k[1]), NextDigests: digests(t, k[2])}, all(k[1]))
	rotation := at.records[2]
	at.interact(all(k[1]))
	logs["recovered"] = &at
	before, why := signedKeyLog(recovered.aid, recovered.records)
	if why != "" {
		t.Fatal(why)
	}
	raw = mustRawOf(rotation)
	m := append(append([]byte{}, raw...), "-AAB"+rotation["cesr_signature"].(string)...)
	if got, err := before.Admit(m); err != nil || got.Supersedes != len(replaced) {
		t.Fatalf("the rotation recovers nothing: %v", err)
	}
	return logs
}

// VerifiedCopy takes a log one event at a time. It judges it as the check of
// the whole log does: honest logs of every kind, and each of them with
// something wrong at each place, get the same verdict and the same key state.
func TestACopyIsJudgedAsTheWholeLogIs(t *testing.T) {
	stranger := newKeys(t, 1)[0]
	taken, refused := 0, 0
	for name, l := range honestLogs(t) {
		same := func(what string, aid string, records []map[string]interface{}) bool {
			t.Helper()
			whole, why := signedKeyLog(aid, records)
			state, ordered := signedInOrder(aid, records)
			if (why == "") != (ordered == "") {
				t.Errorf("%s, %s: the whole log: %q; in order: %q", name, what, why, ordered)
				return false
			}
			// The same, for a log as messages.
			if msgs, err := drivers.SignedMessagesFromRecords(records); err == nil {
				got, err := VerifyInOrder(aid, msgs)
				if (err == nil) != (why == "") || err == nil && !reflect.DeepEqual(whole.State(), got) {
					t.Errorf("%s, %s: the whole log: %q; its messages in order: %v", name, what, why, err)
				}
			}
			if why != "" {
				refused++
				return false
			}
			taken++
			if !reflect.DeepEqual(whole.State(), state) {
				t.Errorf("%s, %s: the state differs:\n%+v\n%+v", name, what, whole.State(), state)
			}
			return true
		}
		if !same("as it is", l.aid, l.records) {
			t.Errorf("%s: an honest log is refused", name)
		}
		if copied, why := VerifiedCopy(l.aid, l.records); len(copied) != len(l.records) {
			t.Errorf("%s: no copy: %s", name, why)
		}
		same("for another identity", "E"+strings.Repeat("A", 43), l.records)
		same("its founding for another identity", "E"+strings.Repeat("A", 43), l.records[:1])

		for i, rec := range l.records {
			changed := func(what string, by ...map[string]interface{}) {
				t.Helper()
				with := append(append(append([]map[string]interface{}{}, l.records[:i]...), by...), l.records[i+1:]...)
				if len(with) > 0 {
					same(fmt.Sprintf("event %d %s", i, what), l.aid, with)
				}
			}
			raw, sigs := mustRawOf(rec), rec["cesr_signatures"].([]string)
			changed("left out")
			changed("twice", rec, rec)
			if i > 0 {
				changed("before the one it follows", rec, l.records[i-1])
			}
			for _, other := range honestLogs(t)["one key"].records[:2] {
				changed("of another log", other)
			}
			// Every choice of its signatures, so each threshold is met and missed.
			for set := 1; set < 1<<len(sigs); set++ {
				var some []string
				for j, s := range sigs {
					if set>>j&1 == 1 {
						some = append(some, s)
					}
				}
				changed(fmt.Sprintf("under signatures %b", set), signedAs(raw, some))
			}
			wrong := signAt(t, stranger, raw, keri.SamePlace(0))
			changed("under a stranger's signature", signedAs(raw, []string{wrong}))
			changed("under a stranger's signature too", signedAs(raw, append([]string{wrong}, sigs...)))
			changed("under a signature of no listed key", signedAs(raw, append([]string{signAt(t, stranger, raw, keri.SamePlace(9))}, sigs...)))
			edited := strings.Replace(string(raw), `"s":"`, `"s":"1`, 1)
			changed("with another number", signedAs([]byte(edited), sigs))
			changed("with something after it", signedAs(append(append([]byte{}, raw...), "-AAB"+sigs[0]...), sigs))
		}
	}
	if taken < 20 || refused < 100 {
		t.Fatalf("%d logs were taken and %d refused, too few to show anything", taken, refused)
	}
	t.Logf("%d logs taken and %d refused, both ways", taken, refused)
}

// A log of no events is no identity's, in order as well as whole.
func TestAnEmptyLogIsRefused(t *testing.T) {
	if _, err := keri.ValidateSignedKEL(nil); err == nil {
		t.Fatal("the whole log is taken")
	}
	for _, none := range [][][]byte{nil, {}} {
		if state, err := VerifyInOrder("E"+strings.Repeat("A", 43), none); err == nil || state != nil {
			t.Errorf("in order it leaves the state %v, with the error %v", state, err)
		}
	}
}

// With the error about an event that does not verify comes the state after the
// events before it, whether keri-go refuses it or it is refused unread.
func TestALogIsVerifiedUpToItsFirstWrongEvent(t *testing.T) {
	k := newKeys(t, 2)
	l := founds(t, keri.InceptionInput{Keys: pubs(t, k[0]), NextDigests: digests(t, k[1])}, all(k[0]))
	l.interact(all(k[0]))
	msgs, err := drivers.SignedMessagesFromRecords(l.records)
	if err != nil {
		t.Fatal(err)
	}
	for name, wrong := range map[string]string{
		"an event out of place":       string(msgs[0]),
		"an event with a key of none": strings.Replace(string(msgs[0]), `"k":["`, `"k":["","`, 1),
	} {
		state, err := VerifyInOrder(l.aid, [][]byte{msgs[0], msgs[1], []byte(wrong)})
		if err == nil || state == nil || state.SN() != 1 {
			t.Errorf("%s: %+v, %v", name, state, err)
		}
	}
	if state, err := VerifyInOrder(l.aid, msgs[1:]); err == nil || state != nil {
		t.Errorf("with nothing before it: %+v, %v", state, err)
	}
}

// The one difference: a next key's digest that is shorter than any digest. No
// key can open it.
func TestACopyWithADigestThatIsNoneIsRefused(t *testing.T) {
	k := newKeys(t, 1)
	l := founds(t, keri.InceptionInput{Keys: pubs(t, k[0]), NextDigests: []string{"none"}}, all(k[0]))
	if _, why := signedKeyLog(l.aid, l.records); why != "" {
		t.Fatalf("the whole log is refused too, so there is no difference: %s", why)
	}
	msgs, err := drivers.SignedMessagesFromRecords(l.records)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyInOrder(l.aid, msgs); err != nil {
		t.Fatalf("VerifyInOrder judges it as the whole log is, and refuses it: %v", err)
	}
	if copied, _ := VerifiedCopy(l.aid, l.records); copied != nil {
		t.Fatal("a copy that commits to no digest is taken")
	}
}

// A copy is checked up to the first event that does not verify, and no
// further: what the events after it hold costs nothing.
func TestACopyIsCheckedNoFurtherThanItsFirstWrongEvent(t *testing.T) {
	k := newKeys(t, 3)
	l := founds(t, keri.InceptionInput{Keys: pubs(t, k[0]), NextDigests: digests(t, k[1])}, all(k[0]))
	names := witnessesOf(200).keys
	one := 1
	l.rotate(keri.RotationInput{Keys: pubs(t, k[1]), NextDigests: digests(t, k[2]), Adds: names, Toad: &one}, all(k[2]))
	wrong := len(l.records)
	made := func(rotations int) float64 {
		for len(l.records) < wrong+rotations {
			raw, err := keri.BuildRotation(keri.RotationInput{Prefix: l.aid, PriorSAID: l.last, SN: l.sn,
				Keys: pubs(t, k[1]), NextDigests: digests(t, k[2]), PriorWitnesses: names, Toad: &one})
			l.add(raw, err, all(k[1]))
		}
		signed, _ := json.Marshal(map[string]interface{}{"kel": l.records})
		var got ServedCopy
		if err := json.Unmarshal(signed, &got); err != nil {
			t.Fatal(err)
		}
		return testing.AllocsPerRun(1, func() {
			if copied, _ := VerifiedCopy(l.aid, got.KEL); copied != nil {
				t.Fatal("a rotation its key did not sign is taken")
			}
		})
	}
	few, many := made(10), made(1010)
	// Reading the records themselves takes some for each; checking an event
	// takes hundreds.
	if each := (many - few) / 1000; each > 60 {
		t.Fatalf("%.0f allocations for each event after the wrong one", each)
	}
}
