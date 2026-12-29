package conversationbundle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"identity-agent-core/agentbody"
	"identity-agent-core/agentmessage"
	"identity-agent-core/didcomm"
)

// A conversation the Identity Agent opens under a standing order (ADR-096),
// written by hand and checked through the verifier's entry checks, as the
// other chains here are. The harness has no key log for the AI agent, so the
// faults that say so are set aside.

type ordered struct {
	t     *testing.T
	root  *conversation
	bot   *didcomm.KeySet
	words []string
}

func newOrdered(t *testing.T) *ordered {
	t.Helper()
	bot, err := didcomm.GenerateKeySet("EBOT")
	if err != nil {
		t.Fatal(err)
	}
	return &ordered{t: t, root: newConversation(t), bot: bot}
}

func (o *ordered) append(keys *didcomm.KeySet, words string, rec agentmessage.Record) {
	o.t.Helper()
	c := o.root
	c.now = c.now.Add(time.Second)
	rec.Conversation, rec.Seq, rec.IATime = "c1", len(c.chain)+1, c.now.UTC().Format(time.RFC3339Nano)
	rec.MessageID, rec.BodyHash = agentmessage.EntryID(rec.Seq), agentmessage.HashBody([]byte(words))
	if n := len(c.chain); n > 0 {
		rec.PrevHash = c.chain[n-1].Hash
	}
	if rec.Statement != nil {
		rec.Statement.BodyHash = rec.BodyHash
		signer := edSigner{ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))}
		host, verkey, _ := agentbody.Identity(signer)
		rec.Statement.Host, rec.HostVerkey = host, verkey
		sig, err := agentmessage.Sign(signer, *rec.Statement)
		if err != nil {
			o.t.Fatal(err)
		}
		rec.HostSignature = sig
	}
	env, err := agentmessage.Countersign(keys, rec)
	if err != nil {
		o.t.Fatal(err)
	}
	c.chain = append(c.chain, agentmessage.Entry{Seq: rec.Seq, Envelope: env, Hash: agentmessage.Hash(env)})
	o.words = append(o.words, words)
}

// order writes the entry that opens a run, as change makes it.
func (o *ordered) order(change func(*agentmessage.Record)) {
	r := agentmessage.Record{Kind: agentmessage.KindAsk, From: rootAID, To: "EBOT", OpenedBy: rootAID,
		StandingOrder: &agentmessage.StandingOrder{OrderID: "o1", OrderVersion: 1, OrderDigest: agentmessage.HashBody([]byte("order")),
			Due: "2026-11-06T12:00:00Z", ApprovedBy: agentmessage.HashBody([]byte("ask"))}}
	if change != nil {
		change(&r)
	}
	o.append(o.root.keys, "Write the daily summary.", r)
}

// answers writes what the AI agent says back to whoever opened the run.
func (o *ordered) answers(kind string, opener string) {
	st := &agentmessage.Statement{Conversation: "c1", Kind: kind, From: "EBOT", To: rootAID, InReplyTo: "e1",
		HostNonce: "nonce-0123456789abcdef", HostTime: o.root.now.Format(time.RFC3339), BodyCredential: "EBODY"}
	o.append(o.bot, "Done.", agentmessage.Record{Kind: kind, From: "EBOT", To: rootAID, InReplyTo: "e1", OpenedBy: opener,
		BodyCredential: "EBODY", GrantSAID: "Egrant", Statement: st})
}

// ended writes the Identity Agent's note that the run's ask ended unanswered.
func (o *ordered) ended(state, to string) {
	why := ""
	if state != agentmessage.OutcomeClosedUnanswered {
		why = "its computer is gone"
	}
	o.append(o.root.keys, "", agentmessage.Record{Kind: agentmessage.KindOutcome, From: rootAID, To: to, OpenedBy: rootAID,
		InReplyTo: "e1", Outcome: &agentmessage.Outcome{Entry: "e1", State: state, Reason: why}})
}

func (o *ordered) check() *verifier {
	o.t.Helper()
	b := o.root.bundle(false)
	for i := range b.Entries {
		b.Entries[i].Body = base64.StdEncoding.EncodeToString([]byte(o.words[i]))
	}
	rootDID, _ := o.root.keys.DID()
	botDID, _ := o.bot.DID()
	v := newVerifier()
	v.b, v.hashes, v.signedOnce, v.answered, v.notes, v.repliedTo = b, map[int]string{}, map[string]int{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	v.b.Root = rootAID
	v.dids = map[string]*didcomm.DID{rootAID: rootDID, "EBOT": botDID}
	v.checkEntries()
	return v
}

func faultsAt(v *verifier, where, containing string) bool {
	for _, f := range v.r.Faults {
		if f.Where == where && strings.Contains(f.Why, containing) {
			return true
		}
	}
	return false
}

// onlyMissingKeyLogs is the faults that are not about the key logs and
// credentials the harness leaves out.
func onlyMissingKeyLogs(v *verifier, where string) string {
	var keep []string
	for _, f := range v.r.Faults {
		if f.Where == where && !strings.Contains(f.Why, "no verified key log") && !strings.Contains(f.Why, "does not carry") {
			keep = append(keep, f.Why)
		}
	}
	return strings.Join(keep, "\n")
}

func TestAStandingOrderOpensAConversation(t *testing.T) {
	o := newOrdered(t)
	o.order(nil)
	v := o.check()
	if got := onlyMissingKeyLogs(v, "entry 1"); got != "" {
		t.Fatalf("the run's opening has faults: %s", got)
	}
	if m := v.r.Messages[0]; m.Sender != "identity agent" {
		t.Fatalf("the opening's sender is %q", m.Sender)
	}
	if got := strings.Join(v.r.CannotRuleOut, "\n"); !strings.Contains(got, "standing order") {
		t.Fatalf("the report does not say that the approval is the Identity Agent's word: %q", got)
	}
}

func TestAnOpeningUnderAStandingOrderIsRefusedWhenItIsNotOne(t *testing.T) {
	for name, change := range map[string]func(*agentmessage.Record){
		"at the depth of an ask":   func(r *agentmessage.Record) { r.Depth = 1 },
		"with no approval":         func(r *agentmessage.Record) { r.StandingOrder.ApprovedBy = "" },
		"with a grant":             func(r *agentmessage.Record) { r.GrantSAID = "Egrant" },
		"opened by another":        func(r *agentmessage.Record) { r.OpenedBy = "EBOT" },
		"to the Identity Agent":    func(r *agentmessage.Record) { r.To = rootAID },
		"with no order to carry":   func(r *agentmessage.Record) { r.StandingOrder = nil },
		"of an AI agent's own say": func(r *agentmessage.Record) { r.From, r.OpenedBy, r.To = "EBOT", "EBOT", "EOTHER" },
	} {
		o := newOrdered(t)
		if strings.HasPrefix(name, "of an AI agent") {
			r := agentmessage.Record{Kind: agentmessage.KindAsk, StandingOrder: &agentmessage.StandingOrder{OrderID: "o1", OrderVersion: 1,
				OrderDigest: agentmessage.HashBody([]byte("o")), Due: "2026-11-06T12:00:00Z", ApprovedBy: agentmessage.HashBody([]byte("a"))}}
			change(&r)
			o.append(o.bot, "task", r)
		} else {
			o.order(change)
		}
		v := o.check()
		if onlyMissingKeyLogs(v, "entry 1") == "" {
			t.Errorf("%s: accepted", name)
		}
		if v.orderFor != "" {
			t.Errorf("%s: the conversation was taken for a run's", name)
		}
	}
}

func TestAStandingOrderIsOnlyTheFirstEntry(t *testing.T) {
	o := newOrdered(t)
	o.order(nil)
	o.order(nil)
	if v := o.check(); onlyMissingKeyLogs(v, "entry 2") == "" {
		t.Fatal("a second entry under a standing order was accepted")
	}
}

func TestOnlyTheAnswersOfARunGoToTheIdentityAgent(t *testing.T) {
	for _, kind := range []string{agentmessage.KindReply, agentmessage.KindFailure, agentmessage.KindProgress} {
		o := newOrdered(t)
		o.order(nil)
		o.answers(kind, rootAID)
		if v := o.check(); faultsAt(v, "entry 2", "it is addressed to "+rootAID) {
			t.Errorf("a %s to the Identity Agent in a run was faulted: %+v", kind, v.r.Faults)
		}
		// The same from a conversation the Identity Agent did not open.
		o = newOrdered(t)
		o.order(func(r *agentmessage.Record) { r.StandingOrder = nil })
		o.answers(kind, rootAID)
		if v := o.check(); !faultsAt(v, "entry 2", "it is addressed to "+rootAID) {
			t.Errorf("a %s to the Identity Agent outside a run was accepted: %+v", kind, v.r.Faults)
		}
	}
}

// The AI agent the order is for stands in the opener's place: a chain under a
// run reaches no further than it could have itself.
func TestAnAskUnderARunReachesNoFurtherThanTheAIAgentTheOrderIsFor(t *testing.T) {
	o := newOrdered(t)
	o.order(nil)
	o.answers(agentmessage.KindProgress, rootAID)
	v := o.check()
	if v.opener.From != "EBOT" {
		t.Fatalf("the AI agent the order is for does not stand in the opener's place: %+v", v.opener)
	}
	v.creds["Egrant"] = openingGrant("Egrant", "EBOT", "EB")
	ask := agentmessage.Record{MessageID: "m3", Seq: 3, Kind: agentmessage.KindAsk, From: "EB", To: "EC", GrantSAID: "Egrant_b", IATime: "2026-11-06T12:01:00Z"}
	v.r.Faults = nil
	v.checkOpenerReach("entry 3", ask, localAskAllowed(agentmessage.AskArgs("EC", "words")))
	if !strings.Contains(openingFaults(v), "could not have asked") {
		t.Fatalf("an ask beyond the AI agent the order is for: %q", openingFaults(v))
	}
}

// close writes the Identity Agent's close of the run, as change makes it.
func (o *ordered) close(change func(*agentmessage.Record)) {
	r := agentmessage.Record{Kind: agentmessage.KindClose, From: rootAID, To: "EBOT", OpenedBy: rootAID,
		StandingOrder: &agentmessage.StandingOrder{OrderID: "o1", OrderVersion: 1, OrderDigest: agentmessage.HashBody([]byte("order")),
			Due: "2026-11-06T12:00:00Z", ApprovedBy: agentmessage.HashBody([]byte("ask"))}}
	if change != nil {
		change(&r)
	}
	o.append(o.root.keys, "", r)
}

func TestTheIdentityAgentClosesTheRunItOpened(t *testing.T) {
	o := newOrdered(t)
	o.order(nil)
	o.close(nil)
	v := o.check()
	if got := onlyMissingKeyLogs(v, "entry 2"); got != "" || !v.closed {
		t.Fatalf("the close has faults (closed %v): %s", v.closed, got)
	}
	// An answer that comes late is kept, as after any close; an ask is not.
	o.answers(agentmessage.KindReply, rootAID)
	if v := o.check(); faultsAt(v, "entry 3", "closed") {
		t.Fatalf("a late answer was faulted: %+v", v.r.Faults)
	}
	st := &agentmessage.Statement{Conversation: "c1", Kind: agentmessage.KindAsk, From: "EBOT", To: "EOTHER", InReplyTo: "e1",
		HostNonce: "nonce-fedcba9876543210", HostTime: o.root.now.Format(time.RFC3339), BodyCredential: "EBODY"}
	o.append(o.bot, "more", agentmessage.Record{Kind: st.Kind, From: st.From, To: st.To, InReplyTo: st.InReplyTo, OpenedBy: rootAID,
		BodyCredential: st.BodyCredential, GrantSAID: "Egrant", Statement: st})
	if v := o.check(); !faultsAt(v, "entry 4", "had been closed") {
		t.Fatalf("an ask after the close was accepted: %+v", v.r.Faults)
	}
}

func TestACloseUnderAnOrderEndsOnlyTheRunThatOrderOpened(t *testing.T) {
	const want = "ends the conversation that order opened"
	for name, change := range map[string]func(*agentmessage.Record){
		"with another order":   func(r *agentmessage.Record) { r.StandingOrder.OrderID = "o2" },
		"with another version": func(r *agentmessage.Record) { r.StandingOrder.OrderVersion = 2 },
		"with another digest":  func(r *agentmessage.Record) { r.StandingOrder.OrderDigest = agentmessage.HashBody(nil) },
		"of another time":      func(r *agentmessage.Record) { r.StandingOrder.Due = "2026-11-07T12:00:00Z" },
		"of another approval":  func(r *agentmessage.Record) { r.StandingOrder.ApprovedBy = agentmessage.HashBody(nil) },
		"to another AI agent":  func(r *agentmessage.Record) { r.To = "EOTHER" },
	} {
		o := newOrdered(t)
		o.order(nil)
		o.close(change)
		if v := o.check(); !faultsAt(v, "entry 2", want) {
			t.Errorf("a close %s: %+v", name, v.r.Faults)
		}
	}
	// A conversation the Identity Agent did not open under an order.
	o := newOrdered(t)
	o.order(func(r *agentmessage.Record) { r.StandingOrder = nil })
	o.close(nil)
	if v := o.check(); !faultsAt(v, "entry 2", want) {
		t.Errorf("a close in another conversation: %+v", v.r.Faults)
	}
}

// A lost computer is told to whoever asked, which in a run is the Identity
// Agent, under what holds for a person's ask: once, in an open conversation.
func TestALostComputerOfARunIsToldToTheIdentityAgent(t *testing.T) {
	addressed := "it is addressed to " + rootAID
	o := newOrdered(t)
	o.order(nil)
	o.ended(agentmessage.OutcomeBodyLost, rootAID)
	if v := o.check(); onlyMissingKeyLogs(v, "entry 2") != "" || faultsAt(v, "entry 2", addressed) || !v.endedAsk["e1"] {
		t.Fatalf("%+v", v.r.Faults)
	}
	o.ended(agentmessage.OutcomeBodyLost, rootAID)
	if v := o.check(); !faultsAt(v, "entry 3", "an ask ends so once") {
		t.Fatalf("told twice: %+v", v.r.Faults)
	}

	o = newOrdered(t)
	o.order(nil)
	o.close(nil)
	o.ended(agentmessage.OutcomeBodyLost, rootAID)
	if v := o.check(); !faultsAt(v, "entry 3", "a close ends an ask itself") {
		t.Fatalf("after the close: %+v", v.r.Faults)
	}

	// No other outcome goes to the Identity Agent, and none outside a run.
	o = newOrdered(t)
	o.order(nil)
	o.ended(agentmessage.OutcomeNotDelivered, rootAID)
	if v := o.check(); !faultsAt(v, "entry 2", addressed) {
		t.Errorf("not-delivered to the Identity Agent: %+v", v.r.Faults)
	}
	o = newOrdered(t)
	o.order(func(r *agentmessage.Record) { r.StandingOrder = nil })
	o.ended(agentmessage.OutcomeBodyLost, rootAID)
	if v := o.check(); !faultsAt(v, "entry 2", addressed) {
		t.Errorf("outside a run: %+v", v.r.Faults)
	}
}

// A close ends the run's ask by its own note to the AI agent, never to the
// Identity Agent.
func TestAClosedRunsAskEndsTowardTheAIAgent(t *testing.T) {
	o := newOrdered(t)
	o.order(nil)
	o.close(nil)
	o.ended(agentmessage.OutcomeClosedUnanswered, "EBOT")
	if v := o.check(); onlyMissingKeyLogs(v, "entry 3") != "" || !v.endedAsk["e1"] {
		t.Fatalf("%+v", v.r.Faults)
	}
}

// A field this program does not know, the reserved owner_proof, costs the entry
// that carries it and nothing after it.
func TestAnEntryThatCannotBeReadDoesNotStopTheRestBeingChecked(t *testing.T) {
	o := newOrdered(t)
	o.order(nil)
	o.answers(agentmessage.KindReply, rootAID)
	env := o.root.chain[0].Envelope
	did, _ := o.root.keys.DID()
	rec, err := agentmessage.Open(did, env)
	if err != nil {
		t.Fatal(err)
	}
	later, err := agentmessage.CountersignWith(o.root.keys.AID, func(m *didcomm.JWM) (*didcomm.Envelope, error) {
		m.Body = bytes.Replace(m.Body, []byte(`"order_id":`), []byte(`"owner_proof":"x","order_id":`), 1)
		return didcomm.PackSigned(o.root.keys, m)
	}, rec)
	if err != nil {
		t.Fatal(err)
	}
	o.root.chain[0].Envelope, o.root.chain[0].Hash = later, agentmessage.Hash(later)
	v := o.check()
	if !faultsAt(v, "entry 1", "read exactly") {
		t.Fatalf("%+v", v.r.Faults)
	}
	if len(v.r.Messages) != 2 || v.r.Messages[1].Sender == "" {
		t.Fatalf("the entry after it was not checked: %+v", v.r.Messages)
	}
}
