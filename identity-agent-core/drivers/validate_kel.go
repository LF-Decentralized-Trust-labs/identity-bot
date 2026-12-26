package drivers

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"

	keri "github.com/grapeid/keri-go"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/witnessproto"

	"identity-agent-core/iacrypto"
)

// Validating a key log from the bytes it was actually published as.
//
// There is one implementation of this and both engines use it, because
// validation is arithmetic over bytes that are already in hand. It reaches out
// to nothing, holds no state, and there is no version of it that could be right
// for one engine and wrong for the other — so a second implementation could
// only ever be a second thing to get wrong, on the check that decides whether a
// stranger's identity is who they claim.
//
// It takes canonical bytes rather than parsed events, and that is the whole
// point. Two of the checks below are impossible without them:
//
//   - An identifier is a digest over an exact byte sequence in an exact field
//     order. Re-encoding a parsed event in Go sorts its keys, producing a
//     different digest — so "does this log actually belong to this identity"
//     cannot be answered from parsed events at all.
//   - A signature is over those same bytes.
//
// Without the first check, everything else is satisfied by a wholly forged log:
// the forger supplies the keys, the signatures and the chain, and they agree
// with each other perfectly. What makes a log somebody's is that its inception
// derives their identifier.

// ValidateKELInput is a key log to check, as published.
type ValidateKELInput struct {
	// AID is who the log is claimed to belong to.
	AID string
	// RawEvents are the canonical bytes of each event, in order.
	RawEvents [][]byte
	// Signatures are each event's controller signatures, parallel to
	// RawEvents: every one the event carries, since an identity with more than
	// one key signs with as many of them as its signing threshold asks for.
	//
	// Optional and may be sparse: an empty entry means no signature was
	// supplied for that event, which is reported rather than treated as a
	// failure. A log fetched over an introduction often arrives without them.
	Signatures [][]string
	// Receipts are the witness receipts held for these events, keyed by the
	// event's identifier.
	//
	// Optional. Their absence means the log is unwitnessed as far as this
	// caller can see, which is reported separately from whether the log itself
	// is sound — the two answer different questions and a log can be perfectly
	// valid and uncorroborated.
	Receipts map[string][]WitnessReceipt
}

// WitnessReceipt is one witness's statement that it saw an event.
type WitnessReceipt struct {
	WitnessAID    string
	CesrSignature string
	// Source is where the receipt came from: 0 for the log as presented, and
	// one number for each witness answer it was read from. Receipts of one
	// source are bounded among themselves (maxReceiptChecksPerWitness), so a
	// source that fills its list can spend nothing but its own allowance.
	Source int
}

// EventWitnessing is how well corroborated one event is.
type EventWitnessing struct {
	SequenceNumber int    `json:"sequence_number"`
	EventSAID      string `json:"event_said"`
	// Designated is the witness list in force at the event. Events that share
	// a list share this slice.
	Designated []string `json:"designated"`
	Threshold  int      `json:"threshold"`
	// Verified counts receipts from DESIGNATED witnesses whose signature
	// checked out. A receipt from anybody else is not counted, whether or not
	// it verifies: a threshold that could be met by uninvited witnesses is not
	// a threshold, since anyone can generate a key and sign.
	Verified int  `json:"verified"`
	Met      bool `json:"met"`
	// Known is whether the log up to and including this event was read in
	// full, so Designated and Threshold are what the log says. False after an
	// event that did not parse or an establishment event with no usable
	// witness threshold: from there on the list is not known, not empty, and
	// a caller that needs it must not take the zero value for it.
	Known bool `json:"-"`
	// Counted is the designated witnesses whose receipts are counted in
	// Verified, as they were written in the receipts.
	Counted []string `json:"-"`
}

// ValidateKELFromBytes checks a key log and reports what it established.
func ValidateKELFromBytes(in ValidateKELInput) (*DriverValidateKELResponse, error) {
	out := &DriverValidateKELResponse{}
	if len(in.RawEvents) == 0 {
		out.ValidationErrors = []string{
			"an empty key log establishes nothing; this is not a verdict about the identity",
		}
		return out, nil
	}

	// Structure, ordering, the hash chain, and — the check that matters most —
	// that each event's identifier re-derives from its own bytes.
	if err := keri.ValidateKEL(in.RawEvents); err != nil {
		out.EventsValidated = len(in.RawEvents)
		out.ValidationErrors = []string{fmt.Sprintf("the log does not hold together: %v", err)}
		return out, nil
	}

	// Bind the log to the identity BEFORE trusting anything in it.
	//
	// Everything above is satisfied by a forged log, because the forger
	// supplies every part of it. What cannot be forged is that the inception
	// derives the identifier being claimed.
	first, err := keri.ParseEvent(in.RawEvents[0])
	if err != nil {
		return nil, fmt.Errorf("the first event does not parse: %w", err)
	}
	if in.AID != "" && first.Identifier != in.AID {
		out.EventsValidated = len(in.RawEvents)
		out.ValidationErrors = []string{fmt.Sprintf(
			"this log belongs to %s, not %s; a log that is not this identity's has nothing "+
				"to say about its current key", first.Identifier, in.AID)}
		return out, nil
	}

	var problems []string
	unsigned := 0
	var (
		keys      []string
		threshold json.RawMessage
	)
	// Each event's signature as KERI carries it, for the log verifier below.
	signed := make([][]byte, 0, len(in.RawEvents))

	for i, raw := range in.RawEvents {
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			problems = append(problems, fmt.Sprintf("event %d does not parse: %v", i, err))
			continue
		}

		// The key state in force: the keys and the signing threshold the last
		// establishment event put there. The threshold is read from the event's
		// own bytes, as keri-go judges it, so the report and the verdict below
		// cannot disagree about it.
		if ev.Establishment() {
			kt, err := signingThresholdOf(raw)
			if err != nil {
				problems = append(problems, fmt.Sprintf("event %d: %v", i, err))
				continue
			}
			keys, threshold = append([]string(nil), ev.Keys...), kt
		}

		var sigs []string
		if i < len(in.Signatures) {
			sigs = in.Signatures[i]
		}
		// An unindexed signature names no key, so it is read as the first
		// key's only where the key state has one key; with several it is
		// refused rather than guessed at.
		indexed, err := IndexedSignatures(sigs, max(len(keys), 1))
		if err != nil {
			problems = append(problems, fmt.Sprintf("event %d: %v", i, err))
			continue
		}
		if len(indexed) == 0 {
			unsigned++
			continue
		}
		m, err := SignedMessage(raw, indexed)
		if err != nil {
			problems = append(problems, fmt.Sprintf("event %d: %v", i, err))
			continue
		}
		signed = append(signed, m)
	}

	switch {
	case len(problems) > 0:
	case unsigned == 0:
		// Every event carries its signature, so the whole log goes to the one
		// KEL verifier: each event signed by the key state in force, meeting
		// its signing threshold, and each rotation authorised by the prior
		// commitments its signing keys open, as keripy judges it.
		if _, err := keri.ValidateSignedKEL(signed); err != nil {
			problems = append(problems, fmt.Sprintf(
				"the log's signatures do not show its controller authorised it: %v", err))
		}
	default:
		// Some events arrived unsigned, so the log is not verified whatever
		// the rest show. The signed events before the first unsigned one are
		// judged by the one KEL verifier as a log of their own: a log whose
		// signed beginning was not authorised by its controller is not sound,
		// signed or not. Past the first unsigned event there is no verified
		// key state to judge anything against, so nothing after it is judged;
		// the log is reported unverified, as it is.
		signedFirst := 0
		for signedFirst < len(signed) && signedFirst < len(in.Signatures) &&
			hasASignature(in.Signatures[signedFirst]) {
			signedFirst++
		}
		if signedFirst > 0 {
			if _, err := keri.ValidateSignedKEL(signed[:signedFirst]); err != nil {
				problems = append(problems, fmt.Sprintf(
					"the signed events before the first unsigned one do not show its "+
						"controller authorised them: %v", err))
			}
		}
	}

	// How well corroborated the log is, which is a different question from
	// whether it is sound. A log with one history, correctly signed, is valid;
	// whether anybody else saw it is what decides that a SECOND correctly
	// signed history could be recognised as the forgery. Reported alongside
	// rather than folded in, so a caller cannot mistake one for the other.
	witnessing, allMet := witnessingReport(in)
	out.Witnessed = allMet
	for _, row := range witnessing {
		out.WitnessDetail = append(out.WitnessDetail, DriverWitnessedEvent{
			SequenceNumber:   row.SequenceNumber,
			Witnesses:        len(row.Designated),
			Threshold:        row.Threshold,
			ReceiptsVerified: row.Verified,
			Witnessed:        row.Met,
		})
	}
	// The set in force at the end of the log, which is what a caller deciding
	// whether to rely on this identity needs — not the set at any earlier point.
	if n := len(witnessing); n > 0 {
		out.Witnesses = witnessing[n-1].Designated
		out.WitnessThreshold = witnessing[n-1].Threshold
	}

	out.EventsValidated = len(in.RawEvents)
	out.CurrentKeys = keys
	out.SigningThreshold = threshold
	// The one key that speaks for the identity alone, when there is one;
	// empty otherwise, and the caller that needs one asks SigningKey why.
	out.CurrentPublicKey, _ = TheSigningKey(keys, threshold)
	out.ValidationErrors = problems
	out.EventsUnsigned = unsigned

	// Two questions, two answers, because conflating them is how an
	// unauthenticated log gets treated as a proven one.
	//
	// The log holding together says the events parse and chain and the
	// inception derives the identifier. Authorship being proven says somebody
	// holding the declared key actually signed. An unsigned event fails the
	// second without touching the first, and every trust gate in this agent
	// reads KelVerified, so an unsigned log answering "verified" would let a
	// stranger establish a key state by handing over a document they wrote.
	//
	// An unsigned log is not an error, which is why it is not recorded as one:
	// a log fetched over an introduction routinely arrives this way, and
	// calling it malformed would be false. It is simply not verified.
	out.LogSound = len(problems) == 0
	out.KelVerified = len(problems) == 0 && unsigned == 0

	if out.LogSound && unsigned > 0 {
		out.ValidationErrors = []string{fmt.Sprintf(
			"the log holds together and its inception derives %s, but %d of %d events carried "+
				"no signature, so nobody has been shown to have authorised them",
			first.Identifier, unsigned, len(in.RawEvents))}
	}
	return out, nil
}

// ControllerSignature is one controller signature as KERI attaches it.
type ControllerSignature struct {
	keri.IndexedSignature
	// QB64 is the indexed form attached to the event.
	QB64 string
}

// ReadControllerSignature reads a controller signature in the forms the agent
// stores and produces, and returns it indexed as a published stream carries it.
//
// An unindexed signature (0B, or 64 raw bytes in base64) is what this agent's
// own signing path produces, for a single-key identity whose one key sits first
// in both key lists, so it is indexed there. An indexed one (A, B, 2A or 2B) is
// read as keri-go reads it, and the places it names are judged by the log
// verifier, not here.
func ReadControllerSignature(sig string) (ControllerSignature, error) {
	if raw, _, _, err := iacrypto.DecodeEd25519Signature(sig, false); err == nil {
		qb64, err := keri.EncodeIndexedSignature(raw, keri.SamePlace(0))
		if err != nil {
			return ControllerSignature{}, err
		}
		return ControllerSignature{IndexedSignature: keri.IndexedSignature{
			Code: "A", At: keri.SamePlace(0), Raw: raw}, QB64: qb64}, nil
	}
	parsed, err := keri.ParseIndexedSignature(sig)
	if err != nil {
		return ControllerSignature{}, fmt.Errorf("the signature is neither an Ed25519 signature "+
			"nor an indexed one: %w", err)
	}
	return ControllerSignature{IndexedSignature: parsed, QB64: sig}, nil
}

// DecodeRawBytes is the one decoder for the base64 form of an event's bytes
// (raw_bytes_b64). A verdict covers exactly what this returns, so everything
// that reads those bytes decodes them here rather than with its own idea of
// base64: a spelling accepted elsewhere but not here is a record read as
// something the verdict never covered.
func DecodeRawBytes(b64 string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(b64)
}

// EventIDOfRecord is the event identifier (d) and type (t) of one log record,
// read from its raw_bytes_b64 and from nothing else: a field served beside the
// bytes is not covered by a verdict. Empty when the bytes are absent, do not
// decode, or are not an event. This is the one reader of "which event is this
// record" — the store, recovery and corroboration all use it.
func EventIDOfRecord(rec map[string]interface{}) (said, ilk string) {
	rawB64, _ := rec["raw_bytes_b64"].(string)
	return EventIDOfRawB64(rawB64)
}

// EventIDOfRawB64 is EventIDOfRecord for the base64 form alone.
func EventIDOfRawB64(rawB64 string) (said, ilk string) {
	raw, err := DecodeRawBytes(rawB64)
	if err != nil || len(raw) == 0 {
		return "", ""
	}
	var ev struct {
		D string `json:"d"`
		T string `json:"t"`
	}
	if json.Unmarshal(raw, &ev) != nil {
		return "", ""
	}
	return ev.D, ev.T
}

// DecodeRawEvents turns the base64 wire form into bytes, reporting which entry
// failed rather than which index of a slice.
func DecodeRawEvents(rawB64 []string) ([][]byte, error) {
	out := make([][]byte, 0, len(rawB64))
	for i, b := range rawB64 {
		if b == "" {
			return nil, fmt.Errorf("event %d has no canonical bytes, so the log cannot be "+
				"verified; it can only be read", i)
		}
		raw, err := DecodeRawBytes(b)
		if err != nil {
			return nil, fmt.Errorf("event %d is not readable base64: %w", i, err)
		}
		out = append(out, raw)
	}
	return out, nil
}

// ValidateKELInputFromRecords builds validation input out of the record shape
// the agent publishes in an OOBI and keeps in its store.
//
// A published key log travels as event records rather than bare events: each
// carries the event, the canonical bytes it was published as, and the
// controller's signature over them. This pulls out the two that can be checked.
//
// ok is false when the canonical bytes are not all there — a log published by
// an older agent, or by somebody else's implementation that does not send them.
// That is not an error and must not be treated as one; it means only the
// structure can be examined, and the caller has to say so rather than reporting
// a verification it did not perform.
// WitnessReceiptsFromWire reads the receipts published alongside a key log.
//
// Shaped as the wire carries them: event identifier to the receipts covering
// that event. Nothing here is trusted — every receipt is checked against the
// witness that claims to have issued it, and against the designated set, when
// the log is validated. This only reads them.
func WitnessReceiptsFromWire(raw map[string][]map[string]interface{}) map[string][]WitnessReceipt {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string][]WitnessReceipt, len(raw))
	for said, list := range raw {
		for _, r := range list {
			aid, _ := r["witness_aid"].(string)
			sig, _ := r["cesr_signature"].(string)
			if aid == "" || sig == "" {
				continue
			}
			out[said] = append(out[said], WitnessReceipt{WitnessAID: aid, CesrSignature: sig})
		}
	}
	return out
}

func ValidateKELInputFromRecords(aid string, records []map[string]interface{}) (ValidateKELInput, bool) {
	in := ValidateKELInput{AID: aid}
	if len(records) == 0 {
		return in, false
	}
	for _, rec := range records {
		rawB64, _ := rec["raw_bytes_b64"].(string)
		if rawB64 == "" {
			return ValidateKELInput{AID: aid}, false
		}
		raw, err := DecodeRawBytes(rawB64)
		if err != nil {
			return ValidateKELInput{AID: aid}, false
		}
		in.RawEvents = append(in.RawEvents, raw)
		in.Signatures = append(in.Signatures, RecordSignatures(rec))
	}
	return in, true
}

// VerifyReceipt checks a witness receipt against the witness that issued it.
//
// The witness identifier IS the verifying key, because witness identifiers are
// non-transferable. So this needs nothing fetched and nothing trusted: either
// the holder of that key signed this event's digest, or it did not. A
// transferable witness would mean resolving its key log and working out which
// key was in force at the time, for every receipt and every verifier.
//
// This is the earlier form, an unindexed signature over the event's SAID
// string; witnessproto.VerifyEventReceipt reads it, so there is one reader.
func VerifyReceipt(witnessAID, eventSAID, cesrSig string) error {
	if witnessAID == "" || eventSAID == "" || cesrSig == "" {
		return fmt.Errorf("a receipt needs a witness, an event and a signature")
	}
	if witnessproto.IsEventSignedReceipt(cesrSig) {
		return fmt.Errorf("the receipt signature does not decode: it is signed over the event, not its SAID")
	}
	return witnessproto.VerifyEventReceipt(witnessAID, nil, eventSAID, cesrSig, nil)
}

// WitnessKey is the key a witness identifier is made of, in a form to compare
// or count by, and false when it is not a canonical non-transferable
// identifier. Two names for one witness give the same key, so a witness
// counted by its key is counted once however it is written. It is
// witnessproto.WitnessKey.
func WitnessKey(witnessAID string) (string, bool) {
	return witnessproto.WitnessKey(witnessAID)
}

// Designates is whether witnessAID is in the designated list, matched by key
// as the count is, so a witness is the same one however it is written. False for
// a name that is not a witness identifier.
func Designates(designated []string, witnessAID string) bool {
	key, ok := WitnessKey(witnessAID)
	if !ok {
		return false
	}
	for _, d := range designated {
		if k, ok := WitnessKey(d); ok && k == key {
			return true
		}
	}
	return false
}

// maxReceiptChecksPerWitness bounds the signatures checked, at one event, among
// the receipts of one source that name one designated witness. A genuine witness
// issues one receipt per event, so a small allowance covers every honest case.
// What a source holds beyond it is not counted, whoever it names: the bound is a
// limit on what one source can cost, and the page readers apply the same one
// (packages/login-web/test-vectors/seal.json, "witnessed").
const maxReceiptChecksPerWitness = 4

// WitnessingByEvent is the witnessing report for every event of a key log,
// by the event's identifier: one walk of the log for all of them, where
// WitnessingOf walks it once per event asked about.
func WitnessingByEvent(in ValidateKELInput) map[string]EventWitnessing {
	report, _ := witnessingReport(in)
	out := make(map[string]EventWitnessing, len(report))
	for _, row := range report {
		out[row.EventSAID] = row
	}
	return out
}

// WitnessingOf reports, for one event of a key log, who was designated to
// witness it, how many receipts it needs, and how many verified receipts from
// those witnesses it has. False when the event is not in the log.
func WitnessingOf(in ValidateKELInput, eventSAID string) (EventWitnessing, bool) {
	report, _ := witnessingReport(in)
	for _, row := range report {
		if row.EventSAID == eventSAID {
			return row, true
		}
	}
	return EventWitnessing{}, false
}

// witnessingReport works out, for each event, who was designated to witness it
// and how many of those actually did.
//
// The designated set is carried forward through the log rather than read off
// any single event. An inception names the set; a rotation amends it by cutting
// and adding; everything else leaves it alone. Reading only the inception would
// report a set the identity has since changed, and reading only the latest
// event would report nothing for the events before it.
//
// It fails closed. The set and threshold at any event depend on every event
// before it, so once one cannot be read — an event that does not parse, or an
// establishment event whose witness threshold is missing or too large to hold
// — nothing from there on can say who its witnesses are, and that event and
// every later one is reported as not met. Carrying on would inherit the
// previous threshold, which at inception is zero and always met.
func witnessingReport(in ValidateKELInput) ([]EventWitnessing, bool) {
	var (
		designated []string
		listed     []string // designated as the rows give it out: one copy for all that share it
		threshold  int
		report     []EventWitnessing
		broken     bool
	)
	allMet := true

	for _, raw := range in.RawEvents {
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			broken, allMet = true, false
			continue
		}
		var touched bool
		if designated, touched = WitnessesAfter(designated, ev); touched {
			listed = slices.Clip(append([]string(nil), designated...))
		}
		if ev.Establishment() {
			if !ev.HasTOAD || ev.TOAD > math.MaxInt32 {
				broken = true
			} else {
				threshold = int(ev.TOAD)
			}
		}

		row := EventWitnessing{
			SequenceNumber: int(ev.SN),
			EventSAID:      ev.SAID,
			Designated:     listed,
			Threshold:      threshold,
			Known:          !broken,
		}

		// Count each designated witness at most once, by its key. Without that
		// one witness meets any threshold by sending its receipt repeatedly, or
		// under a second spelling of its identifier, which is how a single
		// party becomes a quorum.
		counted := map[string]bool{}
		// Each signature check costs CPU, and a served record can carry about a
		// megabyte of receipts, each naming a designated witness. The allowance is
		// kept per source and witness, never across sources: receipts are pooled
		// from answers that do not trust each other, and one that could spend
		// another's allowance could keep a genuine receipt from being counted.
		// A check is charged only for a receipt that already has the shape of a
		// genuine one (an indexed signature that decodes, at the witness's own
		// place), so text that is not a receipt costs nothing and uses up nothing.
		type spender struct {
			source int
			key    string
		}
		tried := map[spender]int{}
		for _, r := range in.Receipts[ev.SAID] {
			if !Designates(designated, r.WitnessAID) {
				continue
			}
			key, ok := WitnessKey(r.WitnessAID)
			if !ok || counted[key] || !receiptHasItsShape(designated, r) {
				continue
			}
			from := spender{r.Source, key}
			if tried[from] >= maxReceiptChecksPerWitness {
				continue
			}
			tried[from]++
			if err := VerifyEventReceipt(r.WitnessAID, raw, ev.SAID, r.CesrSignature, designated); err != nil {
				continue
			}
			counted[key] = true
			row.Verified++
			row.Counted = append(row.Counted, r.WitnessAID)
		}
		// A threshold of zero is met by definition — an identity that asked for
		// no witnesses is not failing to reach them.
		row.Met = !broken && row.Verified >= threshold
		if !row.Met {
			allMet = false
		}
		report = append(report, row)
	}
	return report, allMet
}

// WitnessesAfter is the witness list in force after ev, given the list before
// it. The rule lives in witnessproto.WitnessesAfter, so a watcher outside the
// core applies exactly the same one; everything in the core that reads a
// witness list reads it through here.
func WitnessesAfter(current []string, ev *keri.Event) ([]string, bool) {
	return witnessproto.WitnessesAfter(current, ev)
}

// AppendEvent is the log rawEvents with the event next at its end, for asking
// what the log says once next is in it. It is refused unless next belongs
// there: an inception to a log with nothing in it, and otherwise the event one
// past the last, naming the last as its prior, for the same identifier. A log
// whose events do not all parse is refused too. An event already in the log is
// not added again, so the answer is the same before and after it is stored.
func AppendEvent(rawEvents [][]byte, next []byte) ([][]byte, error) {
	ev, err := keri.ParseEvent(next)
	if err != nil {
		return nil, fmt.Errorf("the event is not readable: %w", err)
	}
	var last *keri.Event
	for i, raw := range rawEvents {
		prev, err := keri.ParseEvent(raw)
		if err != nil {
			return nil, fmt.Errorf("event %d of the key log is not readable: %w", i, err)
		}
		if prev.SAID == ev.SAID {
			return rawEvents, nil
		}
		last = prev
	}
	switch {
	case last == nil:
		if ev.Ilk != "icp" && ev.Ilk != "dip" {
			return nil, fmt.Errorf("the key log holds nothing before this %s event, so the witnesses it follows are not known", ev.Ilk)
		}
	case ev.Ilk == "icp" || ev.Ilk == "dip":
		return nil, fmt.Errorf("a %s event cannot follow events already in the key log", ev.Ilk)
	case ev.SN != last.SN+1 || ev.PriorSAID != last.SAID || ev.Identifier != last.Identifier:
		return nil, fmt.Errorf("the event (sequence %d) does not follow the last event of the key log (sequence %d)", ev.SN, last.SN)
	}
	return append(append([][]byte(nil), rawEvents...), next), nil
}

// receiptHasItsShape is whether a receipt is worth a signature check: a receipt
// signed over the event is an indexed signature that decodes, indexed at the
// witness's own place in the list. The earlier form, over the digest, has no
// index to look at.
func receiptHasItsShape(designated []string, r WitnessReceipt) bool {
	if !IsEventSignedReceipt(r.CesrSignature) {
		return len(r.CesrSignature) == 88 && strings.HasPrefix(r.CesrSignature, "0B")
	}
	if CheckReceiptShape(r.WitnessAID, r.CesrSignature) != nil {
		return false
	}
	_, index, _, err := iacrypto.DecodeIndexedEd25519SignatureQB64(r.CesrSignature)
	return err == nil && WitnessPosition(designated, r.WitnessAID) == index
}
