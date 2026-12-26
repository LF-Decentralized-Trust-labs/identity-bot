package watcher

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/witness"
)

// A contact is refused on proof of duplicity, never on a count of watchers.
//
// A standing watcher answers a digest. When its digest differs from the log a
// contact presented, the digest alone cannot say who is wrong: the presenter may
// have forked its log, or the watcher may be broken or lying. So the watcher is
// asked for its copy of the log with the controller signatures, and this file
// judges the two with keri-go, which is also what a witness uses (see
// witness/an_event_is_admitted_to_the_log_it_follows.go):
//
//   - the watcher's log must itself verify (self-certifying inception, every
//     event signed by the key state in force); one that does not is the
//     watcher's fault, not the contact's;
//   - each event of it that the presented log does not hold is admitted to the
//     presented log with SignedKELResult.Admit, which applies KERI's rule that a
//     recovery rotation replaces only the interactions after the last
//     establishment event;
//   - a different event at a place the presented log holds, correctly signed
//     under the state before that place, is two histories signed by the one
//     controller: duplicity, proven by the two events, whoever hands them over.
//
// One watcher's evidence is enough, because a watcher cannot forge a controller
// signature. Nothing here counts watchers.

// proofKind is what judging a watcher's log against the presented log found.
type proofKind int

const (
	// proofUnprovable is a disagreement that cannot be settled: the presented
	// log came without its signed bytes, or does not verify, or the watcher
	// would not hand its log over, or the disagreement turns on a delegator's
	// log (a delegated rotation at a taken place, which keri-go refuses and says
	// is not by itself duplicity). Shown to the owner, blocks nothing.
	proofUnprovable proofKind = iota
	// proofFork is two events at one place, each validly signed: duplicity.
	proofFork
	// proofWatcherFaulty is a watcher whose answer does not hold up, shown by its
	// own log: it does not verify, or an event of it does not verify against the
	// state before it.
	proofWatcherFaulty
	// proofAhead is a watcher holding validly signed later events the presented
	// log lacks. The presenter showed a stale key state.
	proofAhead
	// proofSuperseded is a recovery rotation settling a place the two logs hold
	// differently: not duplicity. When the watcher's log carries the rotation the
	// presented log is stale (adopted, as for proofAhead); when the presented log
	// carries it the watcher is merely behind.
	proofSuperseded
	// proofWatcherBehind is a watcher that holds an older branch the presented log
	// supersedes by recovery.
	proofWatcherBehind
)

func (k proofKind) String() string {
	return [...]string{"unprovable", "duplicity", "faulty", "ahead", "superseded", "behind"}[k]
}

// WatcherLog is the log a watcher served for an identity: its own copy as signed
// messages, and any other events it kept at places it already held something
// else at, so it can hand over the conflicting branch it saw and not only the
// first one.
type WatcherLog struct {
	Messages [][]byte
	// Records are the same events as the records the watcher served, one per
	// message, so an adopted log can be handed on in the shape callers hold.
	Records []map[string]interface{}
	Rival   [][]byte
}

// Evidence is what an alert rests on.
type Evidence struct {
	Kind string `json:"kind"` // "duplicity", "recovery" or "watcher"
	// Identifier is the identity the two events belong to; Reverify refuses
	// events of any other.
	Identifier  string `json:"identifier,omitempty"`
	SequenceNum int    `json:"sequence_number"`
	// HeldMessage and RivalMessage are the two signed events at the contested
	// place, each as an event with its attached signatures (base64). Anyone can
	// verify either with keri.VerifyEvent against the state before the place.
	HeldMessage  string `json:"held_message_b64,omitempty"`
	RivalMessage string `json:"rival_message_b64,omitempty"`
	// PriorMessages is the signed log up to the place before the contested one
	// (base64, one message per event), which is what the key state the two
	// events are checked against is made of. With it an alert can be
	// re-verified from what it stores alone, whatever happens to the kept log.
	PriorMessages []string `json:"prior_messages_b64,omitempty"`
	// Events says what each of the two events is, so a person or a checker can
	// see what forked without decoding the messages: [held, rival]. It is read
	// from the signed messages and adds nothing to what they prove.
	Events []EventDetail `json:"events,omitempty"`
	// Watcher is the standing watcher the rival event came from, or the one flagged.
	Watcher string `json:"watcher,omitempty"`
	// Witness is the witness the rival event came from, where a witness of
	// the identity handed it over (RecordProvenFork).
	Witness string `json:"witness,omitempty"`
	// Why says, for a watcher alert, how its answer did not hold up.
	Why string `json:"why,omitempty"`
	// WrongIdentity is true when the watcher answered about a different
	// identity, which a screen words apart from a signature that failed.
	WrongIdentity bool `json:"wrong_identity,omitempty"`
	// WhyCode names how a flagged watcher's answer failed, as one of the Fault*
	// codes below, so a screen words it from the code and never from Why's English.
	WhyCode string `json:"why_code,omitempty"`
}

// How a flagged watcher's answer did not hold up. These are stored and read by
// clients: add to them, never rename one.
const (
	FaultLogDoesNotVerify   = "log_does_not_verify"   // its log's signatures or chaining fail
	FaultWrongIdentity      = "wrong_identity"        // it answered about another identity
	FaultEventDoesNotVerify = "event_does_not_verify" // an event of its log fails against the state before it
	FaultEventUnreadable    = "event_unreadable"      // an event of its log does not parse
	FaultEventRefused       = "event_refused"         // an event of its log breaks the presented log's own rules
)

// Reverify checks the evidence of a duplicity alert, or of a recovery alert,
// from what it stores and nothing else: the prior log verifies, and both
// events at the contested place are the identity's own, verify against the
// state it leaves, and are two different events. For a duplicity neither is a
// recovery rotation replacing the other. For a recovery the rival is exactly
// that: a rotation KERI lets replace the held event. Anyone can run it.
func (e Evidence) Reverify() error {
	if e.Kind != "duplicity" && e.Kind != "recovery" {
		return errors.New("only duplicity and recovery evidence holds two signed events")
	}
	if e.HeldMessage == "" || e.RivalMessage == "" {
		return errors.New("the evidence does not hold both events")
	}
	var before *keri.KeyState
	var prior [][]byte
	if e.SequenceNum > 0 {
		for _, p := range e.PriorMessages {
			m, err := base64.StdEncoding.DecodeString(p)
			if err != nil {
				return fmt.Errorf("a prior event does not decode: %w", err)
			}
			prior = append(prior, m)
		}
		if len(prior) != e.SequenceNum {
			return fmt.Errorf("the log before place %d is not stored with the evidence", e.SequenceNum)
		}
		log, err := keri.ValidateSignedKEL(prior)
		if err != nil {
			return fmt.Errorf("the log before the contested place does not verify: %w", err)
		}
		before = log.State()
	}
	var said [2]string
	var msgs [2][]byte
	for i, b64 := range []string{e.HeldMessage, e.RivalMessage} {
		m, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return fmt.Errorf("an event does not decode: %w", err)
		}
		msgs[i] = m
		if _, err := keri.VerifyEvent(before, m); err != nil {
			return fmt.Errorf("an event at place %d does not verify: %w", e.SequenceNum, err)
		}
		ev, err := keri.ParseEvent(m)
		if err != nil || int(ev.SN) != e.SequenceNum {
			return errors.New("an event is not at the contested place")
		}
		if e.Identifier == "" || ev.Identifier != e.Identifier {
			return errors.New("an event is not of the identity the evidence is about")
		}
		said[i] = ev.SAID
	}
	if said[0] == said[1] {
		return errors.New("the two events are the same event")
	}
	// A recovery rotation replaces an interaction at its place: the pair is
	// then one history and its repair, not a fork, whichever of the two the
	// rotation is.
	replaces := e.SequenceNum > 0 && recoveryRetires(prior, msgs[0], msgs[1])
	replaced := e.SequenceNum > 0 && recoveryRetires(prior, msgs[1], msgs[0])
	if e.Kind == "recovery" {
		if !replaces {
			return errors.New("the second event is not a recovery rotation that replaces the first")
		}
		return nil
	}
	if replaces || replaced {
		return errors.New("one event is a recovery rotation replacing the other, which is not duplicity")
	}
	return nil
}

// EventDetail is what one of the two events at the contested place is.
type EventDetail struct {
	// Role is "held" (this agent's copy) or "rival" (the other watcher's).
	Role string `json:"role"`
	// Type is the event's own type: icp, rot, ixn, dip or drt.
	Type string `json:"type"`
	// SAID is the event's self-addressing identifier, which names its content.
	SAID string `json:"said"`
	// SigningKeys are the keys in force once the event is applied, which are the
	// keys that signed it: a rotation is signed by the keys it brings in.
	// Empty when the event does not verify against the log before it.
	SigningKeys []string `json:"signing_keys,omitempty"`
}

// eventDetails reads the type, SAID and signing keys of the held and rival
// messages. before is the key state at the place before the contested one (nil
// at place 0).
func eventDetails(before *keri.KeyState, held, rival []byte) []EventDetail {
	var out []EventDetail
	for i, m := range [][]byte{held, rival} {
		d := EventDetail{Role: []string{"held", "rival"}[i]}
		if ev, err := keri.ParseEvent(m); err == nil {
			d.Type, d.SAID = ev.Ilk, ev.SAID
		}
		if v, err := keri.VerifyEvent(before, m); err == nil {
			d.SigningKeys = v.State.Keys()
		}
		out = append(out, d)
	}
	return out
}

// withEvents fills Events from the stored messages, so an alert stored before
// the field existed carries it when it is read.
func (e Evidence) withEvents() Evidence {
	if (e.Kind != "duplicity" && e.Kind != "recovery") || len(e.Events) > 0 || e.HeldMessage == "" || e.RivalMessage == "" {
		return e
	}
	held, err1 := base64.StdEncoding.DecodeString(e.HeldMessage)
	rival, err2 := base64.StdEncoding.DecodeString(e.RivalMessage)
	if err1 != nil || err2 != nil {
		return e
	}
	var before *keri.KeyState
	if e.SequenceNum > 0 {
		var prior [][]byte
		for _, p := range e.PriorMessages {
			m, err := base64.StdEncoding.DecodeString(p)
			if err != nil {
				return e
			}
			prior = append(prior, m)
		}
		log, err := keri.ValidateSignedKEL(prior)
		if err != nil {
			return e
		}
		before = log.State()
	}
	e.Events = eventDetails(before, held, rival)
	return e
}

func (e Evidence) json() string {
	b, _ := json.Marshal(e.withEvents())
	return string(b)
}

// proof is the outcome of judging one watcher's log.
type proof struct {
	Kind     proofKind
	Reason   string
	Evidence *Evidence
	// WrongIdentity is set on a faulty watcher whose log, or an event of it,
	// belongs to a different identity from the one asked about. That is not a
	// failed signature: nothing in it was forged, it answered about someone else.
	WrongIdentity bool
	// Code is the Fault* code for a faulty watcher, so nothing reads the Reason.
	Code string
	// Latest is, for proofAhead and proofSuperseded, the verified log with the
	// watcher's later events admitted, and LatestMessages its signed messages.
	// A proofUnprovable for a log too long to judge has LatestMessages too, where
	// its events within the bound go on from the presented log: to compare with
	// other logs, and not to adopt.
	Latest         *keri.SignedKELResult
	LatestMessages [][]byte
	LatestRecords  []map[string]interface{}
	// AlsoFaulty is set when the watcher's answer held a rival that does not
	// verify beside one that does: the verdict stands on the valid one, and the
	// watcher is flagged for the other.
	AlsoFaulty string
	// AlsoWrongIdentity says AlsoFaulty is a rival that belongs to another identity.
	AlsoWrongIdentity bool
	// AlsoCode is the Fault* code of AlsoFaulty.
	AlsoCode string
}

// tooLongToJudge is whether err is only that a log's witness lists hold more
// names than are checked (keri.FaultTooManyWitnessNames). The identity wrote
// those lists, so it says nothing about the watcher that shows them.
func tooLongToJudge(err error) bool {
	var ve *keri.ValidationError
	return errors.As(err, &ve) && len(ve.Faults) == 1 && ve.Has(keri.FaultTooManyWitnessNames)
}

const tooLongReason = "its log holds more witness names than are checked, so nothing can be proven either way"

// judgeWatcherLog is the classifier, and keeps its reasons short
// (keri.ShortReason): an alert and an event hold them, and their text can quote
// what the watcher sent. presented are the presented log's signed messages, in
// order.
func judgeWatcherLog(aid string, presented [][]byte, theirs *WatcherLog) proof {
	p := classifyWatcherLog(aid, presented, theirs)
	p.Reason, p.AlsoFaulty = keri.ShortReason(p.Reason), keri.ShortReason(p.AlsoFaulty)
	return p
}

func classifyWatcherLog(aid string, presented [][]byte, theirs *WatcherLog) proof {
	cur, err := keri.ValidateSignedKEL(presented)
	if err != nil {
		return proof{Kind: proofUnprovable, Reason: "the presented log does not verify: " + err.Error()}
	}
	if cur.Identifier != aid {
		return proof{Kind: proofUnprovable, Reason: "the presented log is for another identity"}
	}
	if len(theirs.Messages) == 0 {
		return proof{Kind: proofUnprovable, Reason: "it gave a digest but showed no log for it, so nothing can be proven either way"}
	}
	// In order, so that nothing after the first event aid did not sign is
	// checked or kept. Where only the bound on witness names ends the check, the
	// events before it are judged: a fork among them is proven, whatever the
	// identity signed after them.
	judged, logTooLong := theirs.Messages, false
	switch before, err := witness.VerifyInOrder(aid, theirs.Messages); {
	case errors.Is(err, witness.ErrAnotherIdentity):
		return proof{Kind: proofWatcherFaulty, Reason: "its log is for another identity", WrongIdentity: true, Code: FaultWrongIdentity}
	case tooLongToJudge(err):
		if before == nil {
			return proof{Kind: proofUnprovable, Reason: tooLongReason}
		}
		judged, logTooLong = theirs.Messages[:before.SN()+1], true
	case err != nil:
		return proof{Kind: proofWatcherFaulty, Reason: "its log does not verify: " + err.Error(), Code: FaultLogDoesNotVerify}
	}

	msgs := append([][]byte(nil), presented...) // the messages of cur, by place
	moved, superseding, rivalTooLong := false, false, false

	// conflict judges an event at a place cur holds something else at. It returns
	// nil for one that is over the bound on witness names, which proves nothing.
	conflict := func(ev *keri.Event, message []byte) *proof {
		// The judgement is drivers.JudgeAtTakenPlace, the one rule for two
		// events at one place; here it is worded as a verdict on the watcher.
		found, err := drivers.JudgeAtTakenPlace(cur, msgs, ev, message)
		switch found {
		case drivers.TakenDelegated:
			p := proof{Kind: proofUnprovable, Reason: "a delegated rotation at a place already held: " +
				"whether it may replace the held event turns on its delegator's log, which is not by itself duplicity"}
			return &p
		case drivers.TakenUnverified:
			if tooLongToJudge(err) {
				rivalTooLong = true
				return nil
			}
			return &proof{Kind: proofWatcherFaulty, Reason: "an event of its log at place " +
				fmt.Sprint(ev.SN) + " does not verify against the state before it: " + err.Error(), Code: FaultEventDoesNotVerify}
		case drivers.TakenRetired:
			// The rival is what a recovery rotation the presented log holds at this
			// place retires, whether the watcher holds it in its log or kept it as
			// a rival. The case where the watcher's log carries the rotation is the
			// admission above, which supersedes.
			return &proof{Kind: proofWatcherBehind, Reason: "the presented log holds a recovery rotation " +
				"at place " + fmt.Sprint(ev.SN) + " that supersedes what the watcher holds"}
		}
		prior := make([]string, 0, ev.SN)
		for _, m := range msgs[:ev.SN] {
			prior = append(prior, base64.StdEncoding.EncodeToString(m))
		}
		return &proof{Kind: proofFork, Reason: fmt.Sprintf("two validly signed events at place %d", ev.SN),
			Evidence: &Evidence{
				Kind: "duplicity", Identifier: aid, SequenceNum: int(ev.SN),
				HeldMessage:   base64.StdEncoding.EncodeToString(msgs[ev.SN]),
				RivalMessage:  base64.StdEncoding.EncodeToString(message),
				PriorMessages: prior,
			}}
	}

	// admit takes one event of the watcher's into cur. It returns a proof when
	// that settles the matter.
	admit := func(message []byte, rival bool) *proof {
		ev, err := keri.ParseEvent(message)
		if err != nil {
			return &proof{Kind: proofWatcherFaulty, Reason: "an event of its log does not parse", Code: FaultEventUnreadable}
		}
		if ev.Identifier != aid {
			return &proof{Kind: proofWatcherFaulty, Reason: "an event of its log belongs to another identity", WrongIdentity: true, Code: FaultWrongIdentity}
		}
		if held := cur.StateAt(ev.SN); held != nil && held.Digest() == ev.SAID {
			return nil // the same event
		}
		if why := witness.WhyNoEvent(ev); why != "" {
			return &proof{Kind: proofWatcherFaulty, Reason: "an event of its log at place " + fmt.Sprint(ev.SN) +
				" does not verify: " + why, Code: FaultEventDoesNotVerify}
		}
		adm, err := cur.Admit(message)
		var ve *keri.ValidationError
		switch {
		case err == nil:
			if rival {
				return nil // a second branch of the watcher's does not move this log
			}
			if adm.Supersedes > 0 {
				superseding = true
			}
			msgs = append(msgs[:len(msgs)-adm.Supersedes], message)
			cur, moved = adm.Log, true
			return nil
		case errors.As(err, &ve) && ve.Has(keri.FaultPlaceTaken):
			return conflict(ev, message)
		case errors.As(err, &ve) && ve.Has(keri.FaultSequenceSkip) && rival:
			return nil // a branch beyond what the presented log holds says nothing about it
		case tooLongToJudge(err):
			// Only a rival: the events of the log itself are within the bound.
			rivalTooLong = true
			return nil
		default:
			return &proof{Kind: proofWatcherFaulty, Reason: "an event of its log is refused by the presented log's own rules: " + err.Error(), Code: FaultEventRefused}
		}
	}

	// A recovery rotation of the presented log over the watcher's older branch
	// settles the whole branch: the events after it are the retired ones.
	settle := func(p *proof) (proof, bool) {
		if p == nil {
			return proof{}, false
		}
		return *p, true
	}
	for _, m := range judged {
		if p, done := settle(admit(m, false)); done {
			return p
		}
	}
	// Every rival is examined. One that does not verify flags the watcher and is
	// set aside, and one over the bound on witness names is passed over; neither
	// hides a valid one behind it.
	alsoFaulty, alsoWrong, alsoCode := "", false, ""
	for _, m := range theirs.Rival {
		p, done := settle(admit(m, true))
		if !done {
			continue
		}
		if p.Kind == proofWatcherFaulty {
			if alsoFaulty == "" {
				alsoFaulty, alsoWrong, alsoCode = p.Reason, p.WrongIdentity, p.Code
			}
			continue
		}
		p.AlsoFaulty, p.AlsoWrongIdentity, p.AlsoCode = alsoFaulty, alsoWrong, alsoCode
		return p
	}
	switch {
	case logTooLong:
		p := proof{Kind: proofUnprovable, Reason: tooLongReason,
			AlsoFaulty: alsoFaulty, AlsoWrongIdentity: alsoWrong, AlsoCode: alsoCode}
		if moved {
			p.LatestMessages = msgs
		}
		return p
	case superseding:
		return proof{Kind: proofSuperseded, Reason: "a recovery rotation the watcher holds replaces the presented log's later interactions",
			Latest: cur, LatestMessages: msgs, AlsoFaulty: alsoFaulty, AlsoWrongIdentity: alsoWrong, AlsoCode: alsoCode}
	case moved:
		return proof{Kind: proofAhead, Reason: "the watcher holds later signed events the presented log lacks",
			Latest: cur, LatestMessages: msgs, AlsoFaulty: alsoFaulty, AlsoWrongIdentity: alsoWrong, AlsoCode: alsoCode}
	case alsoFaulty != "":
		return proof{Kind: proofWatcherFaulty, Reason: alsoFaulty, WrongIdentity: alsoWrong, Code: alsoCode}
	case rivalTooLong:
		return proof{Kind: proofUnprovable, Reason: tooLongReason}
	}
	// The same events, another digest: the two sides digest different renderings
	// of them. Nothing is proven against either, so it is shown, not flagged.
	return proof{Kind: proofUnprovable, Reason: "its digest differs from the presented log's, " +
		"yet its own log holds exactly the presented events"}
}

// recoveryRetires is drivers.RecoveryRetires, the one reading of "a recovery
// rotation replaces this event".
func recoveryRetires(prefix [][]byte, retired, recovery []byte) bool {
	return drivers.RecoveryRetires(prefix, retired, recovery)
}
