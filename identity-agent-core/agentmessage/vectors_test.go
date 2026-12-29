package agentmessage

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"identity-agent-core/agentbody"
	"identity-agent-core/didcomm"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/contractcheck"
	"identity-agent-core/internal/fixedkeys"
	"identity-agent-core/internal/vectorseeds"
)

// Every published vector is what this package produces: the string a body
// signs, the digest of the words, the body's signature; and for the
// conversation, the record, the countersigned envelope and the hash that
// chains each entry to the next. A change to any of them breaks this test
// before it breaks another implementation.
func TestThePublishedMessageVectorsHold(t *testing.T) {
	if contractcheck.Writing(t) {
		writeMessageVectors(t)
	}
	set, err := MessageVectors()
	if err != nil {
		t.Fatal(err)
	}
	if len(set.StandingOrder.Refused) == 0 {
		t.Fatal("the vector file has no standing order")
	}
	o := set.StandingOrder
	if rec, err := Open(&o.Countersigner, o.Envelope); err != nil || !reflect.DeepEqual(rec, o.Record) {
		t.Fatalf("the entry under a standing order does not open to its record: %v", err)
	}
	if err := o.Record.CheckStandingOrder(o.Countersigner.AID); err != nil {
		t.Fatalf("the entry under a standing order: %v", err)
	}
	if o.Record.CheckSenderProof() == nil {
		t.Fatal("the entry under a standing order passed as a message with a sender's proof")
	}
	if rec, err := Open(&o.Countersigner, o.Close.Envelope); err != nil || !reflect.DeepEqual(rec, o.Close.Record) {
		t.Fatalf("the close of the run does not open to its record: %v", err)
	}
	if err := o.Close.Record.CheckStandingOrder(o.Countersigner.AID); err != nil || o.Close.Record.PrevHash != o.Hash {
		t.Fatalf("the close of the run: %v", err)
	}
	if rec, err := Open(&o.Countersigner, o.BodyLost.Envelope); err != nil || !reflect.DeepEqual(rec, o.BodyLost.Record) {
		t.Fatalf("the note of a lost computer does not open to its record: %v", err)
	}
	if err := o.BodyLost.Record.CheckSenderProof(); err != nil || o.BodyLost.Record.To != o.Countersigner.AID || o.BodyLost.Record.PrevHash != o.Hash {
		t.Fatalf("the note of a lost computer: %v", err)
	}
	if len(o.Unreadable) == 0 {
		t.Fatal("the vector file has no unreadable entry")
	}
	for _, e := range o.Unreadable {
		if _, err := Open(&o.Countersigner, e.Envelope); err == nil {
			t.Fatalf("an entry %s was read", e.Name)
		}
	}
	if len(o.Close.Refused) == 0 {
		t.Fatal("the vector file has no refused close")
	}
	for _, r := range slices.Concat(o.Refused, o.Close.Refused) {
		if r.Record.CheckStandingOrder(o.Countersigner.AID) == nil {
			t.Fatalf("%s was accepted; it must be refused", r.Name)
		}
	}
	if len(set.Statements) == 0 || len(set.RefusedStatements) == 0 || len(set.TierStripped) == 0 || len(set.Conversation) < 2 || len(set.RefusedEntries) == 0 {
		t.Fatal("the vector file is missing a section")
	}
	// Recomputed into a second copy read from the file, so nothing the
	// recomputation writes can reach the values it is compared with.
	want, err := MessageVectors()
	if err != nil {
		t.Fatal(err)
	}
	if err := fillMessageVectors(&want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(set, want) {
		got, _ := json.MarshalIndent(set, "", "  ")
		recomputed, _ := json.MarshalIndent(want, "", "  ")
		t.Fatalf("the published message vectors are not what this package produces:\n file:\n%s\n recomputed:\n%s", got, recomputed)
	}
	for _, s := range set.Statements {
		if err := Verify(s.Statement, set.Verkey, s.Signature); err != nil {
			t.Fatalf("%s: %v", s.Name, err)
		}
	}
	for _, r := range set.RefusedStatements {
		if r.Statement.Check() == nil {
			t.Fatalf("%s was accepted; it must be refused", r.Name)
		}
	}
	if len(set.OpeningGrants) == 0 {
		t.Fatal("the vector file has no opening grants")
	}
	for _, g := range set.OpeningGrants {
		if err := CheckOpeningGrant(g.Constraints, g.To); (err == nil) != g.Allowed {
			t.Fatalf("%s: allowed %v, but the check said %v", g.Name, g.Allowed, err)
		}
	}
	for _, s := range set.TierStripped {
		if s.Statement.Tier != "" || s.TierRemoved == "" {
			t.Fatalf("%s: the statement must have no tier and name the one removed", s.Name)
		}
		if Verify(s.Statement, set.Verkey, s.Signature) == nil {
			t.Fatalf("%s: a reader without tiers accepted the signature", s.Name)
		}
		tiered := s.Statement
		tiered.Tier = s.TierRemoved
		if err := Verify(tiered, set.Verkey, s.Signature); err != nil {
			t.Fatalf("%s: the signature does not hold with the tier put back: %v", s.Name, err)
		}
	}
	prev := ""
	for i, e := range set.Conversation {
		rec, err := Open(&set.Countersigner, e.Envelope)
		if err != nil {
			t.Fatalf("entry %d does not open: %v", i, err)
		}
		if !reflect.DeepEqual(rec, e.Record) {
			t.Fatalf("entry %d opens to another record: %+v", i, rec)
		}
		if rec.PrevHash != prev {
			t.Fatalf("entry %d names %q as the entry before it, not %q", i, rec.PrevHash, prev)
		}
		if err := rec.CheckSenderProof(); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		prev = e.Hash
	}
	for _, r := range set.RefusedEntries {
		if _, err := Open(&set.Countersigner, r.Envelope); err == nil {
			t.Fatalf("%s was opened; it must be refused", r.Name)
		}
	}
	wantTo := map[string]string{"EAGENT_B": "EAGENT_B", Person("EPERSON"): "EPERSON", Peer("EBETA", "EREVIEWER"): "EBETA", "": set.Countersigner.AID}
	if len(set.CountersignedTo) != len(wantTo) {
		t.Fatal("the vectors do not show every kind of recipient")
	}
	for _, c := range set.CountersignedTo {
		rec, err := Open(&set.Countersigner, c.Envelope)
		if err != nil || rec.To != c.RecordTo {
			t.Fatalf("%s: %v", c.Name, err)
		}
		jwm, _ := didcomm.UnpackSigned(&set.Countersigner, c.Envelope)
		if len(jwm.To) != 1 || jwm.To[0] != "did:keri:"+wantTo[c.RecordTo] {
			t.Errorf("%s: addressed to %v, want did:keri:%s", c.Name, jwm.To, wantTo[c.RecordTo])
		}
	}
	p := set.Person
	if p.Record.ControllerProof == nil || len(p.Record.ControllerProof.RequestBytes) == 0 {
		t.Fatal("the person's entry carries no request bytes")
	}
	for name, env := range map[string]*didcomm.Envelope{"the person's entry": p.Envelope, "the nested entry": p.NestedEnvelope} {
		rec, err := Open(&p.Countersigner, env)
		if err != nil {
			t.Fatalf("%s does not open: %v", name, err)
		}
		if err := rec.CheckSenderProof(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if rec, _ := Open(&p.Countersigner, p.Envelope); !reflect.DeepEqual(rec, p.Record) {
		t.Fatalf("the person's entry opens to another record: %+v", rec)
	}
}

// The objects a conversation entry is made of are the ones the schema in
// contracts/agent-message describes, and every object it defines is one of
// them.
func TestTheMessageSchemaDescribesTheseTypes(t *testing.T) {
	s, err := contractcheck.Read("../contracts/agent-message/agent-message.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	held := map[string]any{
		"statement":        Statement{},
		"brain":            Brain{},
		"record":           Record{},
		"controller_proof": ControllerProof{},
		"person_ref":       PersonRef{},
		"person_statement": PersonStatement{},
		"person_proof":     PersonProof{},
		"peer_proof":       PeerProof{},
		"outcome":          Outcome{},
		"notice":           Notice{},
		"standing_order":   StandingOrder{},
		"person_message":   PersonMessage{},
		"envelope":         didcomm.Envelope{},
		"jwm":              didcomm.JWM{},
		"messaging_keys":   didcomm.DID{},
	}
	var faults []string
	for def, v := range held {
		faults = append(faults, s.Matches(def, v)...)
	}
	faults = append(faults, s.Unheld(held)...)
	for _, f := range faults {
		t.Error(f)
	}
}

// An implementation written from the schema's prose, in another language,
// agrees with the vector file.
func TestAnIndependentImplementationAgreesWithTheMessageVectors(t *testing.T) {
	contractcheck.Independently(t, "../contracts", "message-vectors.json")
}

// fillMessageVectors computes every derived value in set from its inputs.
func fillMessageVectors(set *MessageVectorSet) error {
	seed, err := hex.DecodeString(set.SeedHex)
	if err != nil {
		return err
	}
	signer := ed25519Signer{ed25519.NewKeyFromSeed(seed)}
	if set.Host, set.Verkey, err = agentbody.Identity(signer); err != nil {
		return err
	}
	for i := range set.Statements {
		s := &set.Statements[i]
		s.Statement.Host = set.Host
		s.Statement.BodyHash = HashBody([]byte(s.Body))
		s.Signed = string(s.Statement.Bytes())
		if s.Signature, err = Sign(signer, s.Statement); err != nil {
			return err
		}
	}

	for i := range set.TierStripped {
		s := &set.TierStripped[i]
		s.Statement.Host = set.Host
		s.Statement.BodyHash = HashBody([]byte(s.Body))
		tiered := s.Statement
		tiered.Tier = s.TierRemoved
		if s.Signature, err = Sign(signer, tiered); err != nil {
			return err
		}
	}

	if len(set.Conversation) == 0 {
		return fmt.Errorf("no conversation")
	}
	ks, err := fixedkeys.KeySet(set.Conversation[0].Record.From, set.CountersignerSeeds)
	if err != nil {
		return err
	}
	did, err := ks.DID()
	if err != nil {
		return err
	}
	set.Countersigner = *did
	prev := ""
	for i := range set.Conversation {
		e := &set.Conversation[i]
		r := &e.Record
		st := r.Statement
		st.Host = set.Host
		st.BodyHash = HashBody([]byte(e.Body))
		r.BodyHash = st.BodyHash
		r.PrevHash = prev
		if r.HostSignature, err = Sign(signer, *st); err != nil {
			return err
		}
		r.HostVerkey = set.Verkey
		if e.Envelope, err = Countersign(ks, *r); err != nil {
			return err
		}
		e.Hash = Hash(e.Envelope)
		prev = e.Hash
	}

	if err := fillPersonVector(set); err != nil {
		return err
	}
	if err := fillStandingOrderVector(set); err != nil {
		return err
	}

	// Countersigned with the right keys, but the message's id is not the
	// record's: the countersignature then vouches for a different entry.
	first := set.Conversation[0].Record
	body, err := json.Marshal(first)
	if err != nil {
		return err
	}
	mismatched, err := didcomm.PackSigned(ks, &didcomm.JWM{
		ID: first.MessageID + "-other", Type: TypeRecord,
		From: "did:keri:" + ks.AID, To: []string{"did:keri:" + first.To},
		CreatedTime: first.IATime, Body: body,
	})
	if err != nil {
		return err
	}
	set.RefusedEntries = []struct {
		Name     string            `json:"name"`
		Envelope *didcomm.Envelope `json:"envelope"`
	}{{Name: "a message id that is not the record's", Envelope: mismatched}}
	set.CountersignedTo = nil
	for _, c := range []struct{ name, to string }{
		{"an AI agent this Identity Agent holds", "EAGENT_B"},
		{"a person", Person("EPERSON")},
		{"an AI agent another Identity Agent holds", Peer("EBETA", "EREVIEWER")},
		{"nobody", ""},
	} {
		rec := Record{MessageID: "m_to_" + fmt.Sprint(len(set.CountersignedTo)), Conversation: "c_vector", Seq: 1,
			IATime: first.IATime, Kind: KindAsk, From: first.From, To: c.to, OpenedBy: first.From}
		env, err := Countersign(ks, rec)
		if err != nil {
			return err
		}
		set.CountersignedTo = append(set.CountersignedTo, struct {
			Name     string            `json:"name"`
			RecordTo string            `json:"record_to"`
			Envelope *didcomm.Envelope `json:"envelope"`
		}{c.name, c.to, env})
	}
	return nil
}

// fillPersonVector computes the person's entry from its inputs: the app's
// signature on the request, the record and its countersigned envelope, and
// the same entry in the nested form records took before request_bytes.
func fillPersonVector(set *MessageVectorSet) error {
	p := &set.Person
	seed, err := hex.DecodeString(p.ControllerSeedHex)
	if err != nil {
		return err
	}
	app := ed25519Signer{ed25519.NewKeyFromSeed(seed)}
	sign := func(request string) (ControllerProof, error) {
		controller, verkey, err := agentbody.Identity(app)
		if err != nil {
			return ControllerProof{}, err
		}
		signed := strings.Join([]string{"IA-CONTROLLER-REQ-V2", controller, "EORGANISATION",
			"POST", "/api/conversations", "2026-10-20T11:59:00Z", "", "", "0", iacrypto.Blake3QB64Must([]byte(request))}, "\n")
		sig, err := agentbody.Sign(app, []byte(signed))
		return ControllerProof{Controller: controller, PublicKey: verkey, SignedString: signed, Signature: sig}, err
	}
	ks, err := fixedkeys.KeySet("EORGANISATION", p.CountersignerSeeds)
	if err != nil {
		return err
	}
	did, err := ks.DID()
	if err != nil {
		return err
	}
	p.Countersigner = *did
	proof, err := sign(p.Request)
	if err != nil {
		return err
	}
	proof.RequestBytes = []byte(p.Request)
	p.Record.BodyHash = HashBody([]byte(p.Body))
	p.Record.ControllerProof = &proof
	if p.Envelope, err = Countersign(ks, p.Record); err != nil {
		return err
	}
	p.Hash = Hash(p.Envelope)

	nested, err := sign(p.NestedRequest)
	if err != nil {
		return err
	}
	nested.Request = json.RawMessage(p.NestedRequest)
	old := p.Record
	old.ControllerProof = &nested
	p.NestedEnvelope, err = Countersign(ks, old)
	return err
}

// fillStandingOrderVector computes the countersigned entry of the standing
// order, with the Identity Agent's keys.
func fillStandingOrderVector(set *MessageVectorSet) error {
	o := &set.StandingOrder
	ks, err := fixedkeys.KeySet(o.Record.From, o.CountersignerSeeds)
	if err != nil {
		return err
	}
	did, err := ks.DID()
	if err != nil {
		return err
	}
	o.Countersigner = *did
	o.Record.BodyHash = HashBody([]byte(o.Body))
	if o.Envelope, err = Countersign(ks, o.Record); err != nil {
		return err
	}
	o.Hash = Hash(o.Envelope)
	o.Close.Record.PrevHash = o.Hash
	if o.Close.Envelope, err = Countersign(ks, o.Close.Record); err != nil {
		return err
	}
	o.Close.Hash = Hash(o.Close.Envelope)
	o.BodyLost.Record.PrevHash = o.Hash
	if o.BodyLost.Envelope, err = Countersign(ks, o.BodyLost.Record); err != nil {
		return err
	}
	o.BodyLost.Hash = Hash(o.BodyLost.Envelope)
	// Each entry otherwise as written, with one key its form does not have, or
	// one value of a type or size the form does not take.
	o.Unreadable = o.Unreadable[:0]
	before := func(at, key string) [2]string { return [2]string{at, key + at} }
	for _, u := range []struct {
		name string
		edit [2]string
	}{
		{"with the reserved owner_proof", before(`"order_id":`, `"owner_proof":"a signature of the owner's",`)},
		{"with a statement that is null", before(`"standing_order":`, `"statement":null,`)},
		{"with an earlier message that is null", before(`"standing_order":`, `"in_reply_to":null,`)},
		{"with an earlier message that is empty", before(`"standing_order":`, `"in_reply_to":"",`)},
		{"with an order version that is true", [2]string{`"order_version":1`, `"order_version":true`}},
		{"with an order version too large", [2]string{`"order_version":1`, `"order_version":9007199254740992`}},
	} {
		env, err := CountersignWith(ks.AID, func(m *didcomm.JWM) (*didcomm.Envelope, error) {
			m.Body = bytes.Replace(m.Body, []byte(u.edit[0]), []byte(u.edit[1]), 1)
			return didcomm.PackSigned(ks, m)
		}, o.Record)
		if err != nil {
			return err
		}
		o.Unreadable = append(o.Unreadable, struct {
			Name     string            `json:"name"`
			Envelope *didcomm.Envelope `json:"envelope"`
		}{u.name, env})
	}
	return nil
}

// refusedRecords is good changed by each of changes, in the order of their names.
func refusedRecords(good func() Record, changes map[string]func(*Record)) (out []RefusedRecord) {
	for _, name := range slices.Sorted(maps.Keys(changes)) {
		r := good()
		changes[name](&r)
		out = append(out, RefusedRecord{name, r})
	}
	return out
}

// writeMessageVectors writes message-vectors.json from the inputs below. Run
// it with IA_WRITE_CONTRACTS=1 when the format changes on purpose, and review
// the diff: every changed line is a change another implementation has to make.
func writeMessageVectors(t *testing.T) {
	t.Helper()
	var set MessageVectorSet
	set.About = "Messages between AI agents, worked through; the rules are in " +
		"contracts/agent-message/agent-message.schema.json. The body's statement signatures are Ed25519, from " +
		"seed_hex. The countersigner's keys come from countersigner_seeds as contracts/README.md describes, and " +
		"every envelope reproduces exactly."
	set.SeedHex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	set.CountersignerSeeds = vectorseeds.Seeds{
		Ed25519:  run(0x30, 32),
		MLDSA65:  run(0x31, 32),
		X25519:   run(0x32, 32),
		MLKEM768: run(0x33, 64),
	}
	type stmt = struct {
		Name      string    `json:"name"`
		Statement Statement `json:"statement"`
		Body      string    `json:"body"`
		Signed    string    `json:"signed"`
		Signature string    `json:"signature"`
	}
	brain := Brain{Provider: "example-harness", Model: "example-model", Session: "s-1", RunHash: "Erun"}
	ask := Statement{Conversation: "c_vector", Kind: KindAsk, From: "EAGENT_A", To: "EAGENT_B", InReplyTo: "m_person",
		Brain: Brain{Provider: "example-harness", Model: "example-model", Session: "s-0"}, HostNonce: "nonce-fedcba9876543210",
		HostTime: "2026-10-20T11:59:30Z", BodyCredential: "EBODYCRED"}
	reply := Statement{Conversation: "c_vector", Kind: KindReply, From: "EAGENT_B", To: "EAGENT_A", InReplyTo: "m_ask",
		Brain: brain, HostNonce: "nonce-0123456789abcdef", HostTime: "2026-10-20T12:00:00Z", BodyCredential: "EBODYCRED"}
	receipt := Statement{Conversation: "c_vector", Kind: KindReceipt, From: "EAGENT_A", To: "EAGENT_B", InReplyTo: "m_reply",
		HostNonce: "nonce-receipt-00000001", HostTime: "2026-10-20T12:00:02Z", BodyCredential: "EBODYCRED"}
	progress := Statement{Conversation: "c_vector", Kind: KindProgress, From: "EAGENT_B", To: "EAGENT_A", InReplyTo: "m_ask",
		Brain: brain, HostNonce: "nonce-progress-000001", HostTime: "2026-10-20T11:59:50Z", BodyCredential: "EBODYCRED"}
	addendum := Statement{Conversation: "c_vector", Kind: KindAddendum, From: "EAGENT_B", To: "EAGENT_A", InReplyTo: "m_ask",
		Brain: brain, HostNonce: "nonce-addendum-00001", HostTime: "2026-10-20T12:05:00Z", BodyCredential: "EBODYCRED"}
	// The same, to a person who asked: addressed to person: and their identifier, as a reply to a person is.
	personAddendum := Statement{Conversation: "c_vector", Kind: KindAddendum, From: "EAGENT_B", To: "person:EPERSON", InReplyTo: "m_person",
		Brain: brain, HostNonce: "nonce-addendum-00002", HostTime: "2026-10-20T12:06:00Z", BodyCredential: "EBODYCRED"}
	// The one who opened a conversation closes it, reopens it, or raises its
	// limit. These address nobody and act on no message; the limit's words are
	// the new limit.
	control := func(kind, nonce, at string) Statement {
		return Statement{Conversation: "c_vector", Kind: kind, From: "EAGENT_A", HostNonce: nonce, HostTime: at, BodyCredential: "EBODYCRED"}
	}
	closeNote := control(KindClose, "nonce-close-00000001", "2026-10-20T12:10:00Z")
	reopenNote := control(KindReopen, "nonce-reopen-0000001", "2026-10-20T12:11:00Z")
	limitNote := control(KindLimit, "nonce-limit-00000001", "2026-10-20T12:12:00Z")
	deepAsk := ask
	deepAsk.Tier, deepAsk.HostNonce, deepAsk.HostTime = TierDeep, "nonce-deep-0000001", "2026-10-20T11:59:40Z"
	opening := Statement{Kind: KindAsk, From: "EAGENT_A", To: "EAGENT_B", Brain: brain,
		HostNonce: "nonce-open-00000001", HostTime: "2026-10-20T11:59:20Z", BodyCredential: "EBODYCRED"}
	set.Statements = []stmt{
		{Name: "an ask that opens a conversation", Statement: opening, Body: "Please review the design in the repository."},
		{Name: "an ask with a tier", Statement: deepAsk, Body: "Review this design for races."},
		{Name: "a reply", Statement: reply, Body: "I run macOS 26.1 on a MacBook Pro."},
		{Name: "an ask", Statement: ask, Body: "Which operating system are you on?"},
		{Name: "a receipt, with no brain", Statement: receipt, Body: ""},
		{Name: "a progress note, which is not the answer", Statement: progress, Body: "Half the files read; no problems so far."},
		{Name: "an addendum to an answer already given, which owes no answer", Statement: addendum, Body: "The last file has finished reading; still no problems."},
		{Name: "an addendum to an answer given to a person", Statement: personAddendum, Body: "AI agent A has since updated to macOS 26.2."},
		{Name: "a close, by the one who opened the conversation, addressed to nobody", Statement: closeNote, Body: ""},
		{Name: "a reopen", Statement: reopenNote, Body: ""},
		{Name: "a raise of the turn limit, whose words are the new limit", Statement: limitNote, Body: "80"},
	}
	type refused = struct {
		Name      string    `json:"name"`
		Statement Statement `json:"statement"`
	}
	withHost := func(s Statement) Statement { s.Host, s.BodyHash = "BHOST", "EHASH"; return s }
	lineBreak := withHost(reply)
	lineBreak.To = "EAGENT_A\nEAGENT_C"
	noTarget := withHost(reply)
	noTarget.InReplyTo = ""
	opensAndNames := withHost(ask)
	opensAndNames.InReplyTo = ""
	namesNoConversation := withHost(ask)
	namesNoConversation.Conversation = ""
	otherKind := withHost(reply)
	otherKind.Kind = "order"
	shortNonce := withHost(reply)
	shortNonce.HostNonce = "fifteen-chars-0"
	badTime := withHost(reply)
	badTime.HostTime = "20 October 2026"
	unknownTier := withHost(ask)
	unknownTier.Tier = "turbo"
	tierOnReply := withHost(reply)
	tierOnReply.Tier = TierQuick
	closeToSomeone := withHost(closeNote)
	closeToSomeone.To = "EAGENT_B"
	closeOnAMessage := withHost(closeNote)
	closeOnAMessage.InReplyTo = "m_ask"
	set.RefusedStatements = []refused{
		{"a close addressed to someone", closeToSomeone},
		{"a close that acts on a message", closeOnAMessage},
		{"a tier that is not quick, standard or deep", unknownTier},
		{"a tier on a reply", tierOnReply},
		{"a line break in a field", lineBreak},
		{"a reply that names no message it acts on", noTarget},
		{"an ask that acts on no message yet names a conversation", opensAndNames},
		{"an ask that acts on a message yet names no conversation", namesNoConversation},
		{"an unknown kind", otherKind},
		{"a nonce of 15 characters", shortNonce},
		{"a time that is not RFC 3339", badTime},
	}

	toB := map[string]interface{}{"to": []string{"EAGENT_B"}}
	perHour := map[string]interface{}{"per_hour": 6}
	set.OpeningGrants = []struct {
		Name        string                 `json:"name"`
		Constraints map[string]interface{} `json:"constraints"`
		To          string                 `json:"to"`
		Allowed     bool                   `json:"allowed"`
	}{
		{"a grant that names whom it opens toward and how often", map[string]interface{}{CapabilityMessageAgent: toB, CapabilityMessageOpen: perHour}, "EAGENT_B", true},
		{"a grant with no constraints at all", map[string]interface{}{}, "EAGENT_B", false},
		{"a grant with no constraint on to", map[string]interface{}{CapabilityMessageAgent: map[string]interface{}{"text": []string{"hello"}}, CapabilityMessageOpen: perHour}, "EAGENT_B", false},
		{"a grant with an empty list for to", map[string]interface{}{CapabilityMessageAgent: map[string]interface{}{"to": []string{}}, CapabilityMessageOpen: perHour}, "EAGENT_B", false},
		{"a grant that names another AI agent", map[string]interface{}{CapabilityMessageAgent: toB, CapabilityMessageOpen: perHour}, "EAGENT_C", false},
		{"a grant that states no count of openings per hour", map[string]interface{}{CapabilityMessageAgent: toB}, "EAGENT_B", false},
		{"a grant whose count of openings per hour is zero", map[string]interface{}{CapabilityMessageAgent: toB, CapabilityMessageOpen: map[string]interface{}{"per_hour": 0}}, "EAGENT_B", false},
		{"a grant whose count of openings per hour is not a whole number", map[string]interface{}{CapabilityMessageAgent: toB, CapabilityMessageOpen: map[string]interface{}{"per_hour": 1.5}}, "EAGENT_B", false},
	}

	stripped := ask
	stripped.HostNonce, stripped.HostTime = "nonce-deep-0000001", "2026-10-20T11:59:40Z"
	set.TierStripped = []struct {
		Name        string    `json:"name"`
		Statement   Statement `json:"statement"`
		Body        string    `json:"body"`
		TierRemoved string    `json:"tier_removed"`
		Signature   string    `json:"signature"`
	}{{Name: "a tiered ask with its tier stripped", Statement: stripped, Body: "Review this design for races.", TierRemoved: TierDeep}}

	// AI agent B answers AI agent A, then tells the person who asked.
	toPerson := reply
	toPerson.To, toPerson.InReplyTo = Person("EPERSON"), "m_person"
	toPerson.HostNonce, toPerson.HostTime = "nonce-0123456789abcdf0", "2026-10-20T12:05:00Z"
	for i, e := range []struct {
		st    Statement
		at    string
		words string
	}{
		{reply, "2026-10-20T12:00:01Z", "I run macOS 26.1 on a MacBook Pro."},
		{toPerson, "2026-10-20T12:05:01Z", "AI agent A is on macOS 26.1."},
	} {
		st := e.st
		set.Conversation = append(set.Conversation, struct {
			Body     string            `json:"body"`
			Record   Record            `json:"record"`
			Envelope *didcomm.Envelope `json:"envelope"`
			Hash     string            `json:"hash"`
		}{Body: e.words, Record: Record{MessageID: fmt.Sprintf("m_reply_%d", i+1), Conversation: st.Conversation,
			Seq: i + 2, IATime: e.at, Kind: st.Kind, From: st.From, To: st.To, InReplyTo: st.InReplyTo, Depth: 1,
			Statement: &st, GrantSAID: "EGRANT", BodyGrade: agentbody.GradeSoftware, BodyCredential: st.BodyCredential,
			OpenedBy: Person("EPERSON")}})
	}
	set.Person.ControllerSeedHex = run(0x50, 32)
	set.Person.Request = "{\"to\": \"EAGENT_A\",\n  \"body\": \"Is 2 < 3 && 5 > 4?\", \"nonce\": \"nonce-person-0001\"}"
	set.Person.Body = "Is 2 < 3 && 5 > 4?"
	set.Person.NestedRequest = `{"to":"EAGENT_A","body":"Is 2 < 3 && 5 > 4?","nonce":"nonce-person-0002"}`
	set.Person.CountersignerSeeds = vectorseeds.Seeds{
		Ed25519:  run(0x60, 32),
		MLDSA65:  run(0x61, 32),
		X25519:   run(0x62, 32),
		MLKEM768: run(0x63, 64),
	}
	set.StandingOrder.CountersignerSeeds = vectorseeds.Seeds{
		Ed25519:  run(0x70, 32),
		MLDSA65:  run(0x71, 32),
		X25519:   run(0x72, 32),
		MLKEM768: run(0x73, 64),
	}
	set.StandingOrder.Body = "Write the daily summary."
	set.StandingOrder.Record = orderedRecord()
	set.StandingOrder.Refused = refusedRecords(orderedRecord, standingOrderRefusals())
	set.StandingOrder.BodyLost.Record = lostRecord()
	set.StandingOrder.Close.Record = closedRecord()
	set.StandingOrder.Close.Refused = refusedRecords(closedRecord, standingOrderCloseRefusals())
	set.Person.Record = Record{MessageID: "m_person", Conversation: "c_vector", Seq: 1, IATime: "2026-10-20T11:59:01Z",
		Kind: KindAsk, From: Person("EPERSON"), To: "EAGENT_A",
		Person: &PersonRef{AID: "EPERSON", Standing: "signer"}, OpenedBy: Person("EPERSON")}
	if err := fillMessageVectors(&set); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(set); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("message-vectors.json", out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	messageVectors = out.Bytes()
}

// run is n bytes counting up from start, hex.
func run(start byte, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return hex.EncodeToString(b)
}
