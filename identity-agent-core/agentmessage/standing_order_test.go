package agentmessage

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"identity-agent-core/didcomm"
)

// orderedRecord is the first entry of a run, as the Identity Agent writes it.
func orderedRecord() Record {
	return Record{
		MessageID: "m_run", Conversation: "c_run", Seq: 1, IATime: "2026-10-20T09:00:01Z", Kind: KindAsk,
		From: "EIDENTITYAGENT", To: "EAGENT_B", OpenedBy: "EIDENTITYAGENT",
		BodyHash: HashBody([]byte("Write the daily summary.")),
		StandingOrder: &StandingOrder{OrderID: "o_daily-1", OrderVersion: 1, OrderDigest: HashBody([]byte("order")),
			Due: "2026-10-20T09:00:00Z", ApprovedBy: HashBody([]byte("ask"))},
	}
}

// closedRecord is the Identity Agent's close of that run.
func closedRecord() Record {
	r := orderedRecord()
	r.MessageID, r.Seq, r.Kind = "m_close", 5, KindClose
	r.IATime, r.PrevHash, r.BodyHash = "2026-10-20T09:05:00Z", HashBody([]byte("the answer")), HashBody(nil)
	return r
}

// lostRecord is the Identity Agent's note that the run's computer was lost.
func lostRecord() Record {
	return Record{
		MessageID: "m_lost", Conversation: "c_run", Seq: 2, IATime: "2026-10-20T09:02:00Z", Kind: KindOutcome,
		From: "EIDENTITYAGENT", To: "EIDENTITYAGENT", OpenedBy: "EIDENTITYAGENT", InReplyTo: "m_run",
		BodyHash: HashBody(nil),
		Outcome:  &Outcome{Entry: "m_run", State: OutcomeBodyLost, Reason: "its computer is gone"},
	}
}

func TestTheCloseOfARunHoldsOnlyAsWritten(t *testing.T) {
	if err := closedRecord().CheckStandingOrder("EIDENTITYAGENT"); err != nil {
		t.Fatal(err)
	}
	for name, change := range standingOrderCloseRefusals() {
		r := closedRecord()
		change(&r)
		if err := r.CheckStandingOrder("EIDENTITYAGENT"); err == nil {
			t.Errorf("a close %s was accepted", name)
		}
	}
}

func TestAnEntryUnderAStandingOrderHoldsOnlyAsWritten(t *testing.T) {
	if err := orderedRecord().CheckStandingOrder("EIDENTITYAGENT"); err != nil {
		t.Fatal(err)
	}
	for name, change := range standingOrderRefusals() {
		r := orderedRecord()
		change(&r)
		if err := r.CheckStandingOrder("EIDENTITYAGENT"); err == nil {
			t.Errorf("an entry %s was accepted", name)
		}
	}
	for _, other := range []string{"", "EAGENT_A", Person("EIDENTITYAGENT"), Peer("EA", "EB")} {
		if err := orderedRecord().CheckStandingOrder(other); err == nil {
			t.Errorf("checked against %q, it was accepted", other)
		}
	}
}

// The check is made against the Identity Agent the reader trusts, so a record
// that an AI agent countersigns for itself is refused.
func TestAnAIAgentCannotWriteItsOwnStandingOrder(t *testing.T) {
	r := orderedRecord()
	r.From, r.OpenedBy = "EAGENT_A", "EAGENT_A"
	if err := r.CheckStandingOrder("EIDENTITYAGENT"); err == nil {
		t.Fatal("an AI agent's own order was accepted")
	}
	if err := r.CheckSenderProof(); err == nil {
		t.Fatal("an AI agent's own order passed as a message with a proof")
	}
}

// A record under an order holds the fields named here and no other: every
// other field of Record, one added later included, refuses it until somebody
// decides otherwise.
func TestEveryFieldOfARecordNotNamedIsRefusedUnderAStandingOrder(t *testing.T) {
	named := []string{"MessageID", "Conversation", "Seq", "PrevHash", "IATime", "Kind", "From", "To", "BodyHash", "OpenedBy", "StandingOrder"}
	rt := reflect.TypeOf(Record{})
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		if slices.Contains(named, f.Name) {
			continue
		}
		for _, r := range []Record{orderedRecord(), closedRecord()} {
			v := reflect.ValueOf(&r).Elem().Field(i)
			switch v.Kind() {
			case reflect.String:
				v.SetString("x")
			case reflect.Int:
				v.SetInt(1)
			case reflect.Pointer:
				v.Set(reflect.New(f.Type.Elem()))
			default:
				t.Fatalf("Record.%s is a %s: say here how to fill it", f.Name, v.Kind())
			}
			if r.CheckStandingOrder("EIDENTITYAGENT") == nil {
				t.Errorf("a %s holding %s was accepted", r.Kind, f.Name)
			}
		}
	}
}

// Every check of a record but CheckStandingOrder refuses one that names a
// standing order, whatever else it carries. The checks are found by their
// names, so a new one is held to this without being listed.
func TestEveryOtherCheckOfARecordRefusesAStandingOrder(t *testing.T) {
	did := &didcomm.DID{AID: "EBETA"}
	with := []Record{orderedRecord(), closedRecord()}
	for _, fill := range []func(*Record){
		func(r *Record) { r.Statement = &Statement{} },
		func(r *Record) { r.ControllerProof = &ControllerProof{} },
		func(r *Record) { r.PersonProof = &PersonProof{} },
		func(r *Record) { r.PeerProof = &PeerProof{} },
		func(r *Record) { r.Kind, r.Outcome = KindOutcome, &Outcome{} },
		func(r *Record) { r.Kind, r.Notice = KindNotice, &Notice{Code: NoticeNotesKept} },
	} {
		r := orderedRecord()
		fill(&r)
		with = append(with, r)
	}
	found := 0
	rt := reflect.TypeOf(Record{})
	for i := 0; i < rt.NumMethod(); i++ {
		m := rt.Method(i)
		if !strings.HasPrefix(m.Name, "Check") || m.Name == "CheckStandingOrder" {
			continue
		}
		found++
		for n, r := range with {
			args := []reflect.Value{reflect.ValueOf(r)}
			for a := 1; a < m.Type.NumIn(); a++ {
				switch m.Type.In(a) {
				case reflect.TypeOf(did):
					args = append(args, reflect.ValueOf(did))
				default:
					args = append(args, reflect.Zero(m.Type.In(a)))
				}
			}
			out := m.Func.Call(args)
			err, _ := out[len(out)-1].Interface().(error)
			if err == nil || !strings.Contains(err.Error(), "CheckStandingOrder") {
				t.Errorf("%s on record %d: %v", m.Name, n, err)
			}
		}
	}
	if found < 2 {
		t.Fatalf("found %d checks of a record", found)
	}
}

// An entry that names an order is read exactly as its contract writes it, so
// nothing rides in it that a reader would skip, the reserved owner_proof
// included.
func TestAnEntryUnderAStandingOrderIsReadStrictly(t *testing.T) {
	ks, err := didcomm.GenerateKeySet("EIDENTITYAGENT")
	if err != nil {
		t.Fatal(err)
	}
	did, err := ks.DID()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(orderedRecord())
	if err != nil {
		t.Fatal(err)
	}
	open := func(b string) (Record, error) {
		env, err := didcomm.PackSigned(ks, &didcomm.JWM{ID: "m_run", Type: TypeRecord, From: "did:keri:EIDENTITYAGENT",
			To: []string{"did:keri:EAGENT_B"}, Body: []byte(b)})
		if err != nil {
			t.Fatal(err)
		}
		return Open(did, env)
	}
	got, err := open(string(body))
	if err != nil || !reflect.DeepEqual(got, orderedRecord()) {
		t.Fatalf("as written: %v", err)
	}
	for name, edit := range map[string][2]string{
		"an owner's proof":             {`"order_id":`, `"owner_proof":"x","order_id":`},
		"a field nobody reads":         {`"standing_order":`, `"words":"do more","standing_order":`},
		"the order in another case":    {`"standing_order":`, `"Standing_Order":`},
		"a field of it in capitals":    {`"due":`, `"DUE":`},
		"the time of the run twice":    {`"due":`, `"due":"2026-10-21T09:00:00Z","due":`},
		"the version written as text":  {`"order_version":1`, `"order_version":"1"`},
		"a proof that is null":         {`"standing_order":`, `"statement":null,"standing_order":`},
		"a notice that is null":        {`"standing_order":`, `"notice":null,"standing_order":`},
		"an empty earlier message":     {`"standing_order":`, `"in_reply_to":"","standing_order":`},
		"a previous hash that is null": {`"prev_hash":""`, `"prev_hash":null`},
		"no depth":                     {`"depth":0,`, ``},
	} {
		b := strings.Replace(string(body), edit[0], edit[1], 1)
		if b == string(body) {
			t.Fatalf("%s: nothing was edited", name)
		}
		if _, err := open(b); err == nil {
			t.Errorf("an entry with %s was read", name)
		}
	}
}
