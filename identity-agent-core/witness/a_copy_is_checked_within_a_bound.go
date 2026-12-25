package witness

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/internal/boundedread"
)

// How much of one served copy of a key log is decoded and checked. Both numbers
// come from the sizes a copy is read under and from no number of keys, since
// KERI lets one event name thousands (an indexed signature's index goes up to
// 4,095).
const (
	// maxCopySignatures is the most records of one list of a copy, and the most
	// controller signatures on a whole copy. It is the most events a log can
	// have within boundedread.OOBI: the smallest event is an interaction of 203
	// bytes, and its record, in base64 with one signature, takes 398. So a log
	// one key signs is never over it, nor is any signed log served within
	// boundedread.Document, where a signature takes at least 88 bytes.
	maxCopySignatures = int(boundedread.OOBI / 398)
	// maxCopyWork is the most bytes checked under signatures: for each event,
	// its length times its signatures. It is the most a copy of
	// boundedread.Document can ask for, which is half of it one event in
	// base64 and the other half signatures of 88 bytes, so no copy of up to
	// that size is over it, and a longer one takes no more.
	maxCopyWork = boundedread.Document * boundedread.Document * 3 / (16 * 88)
)

// ErrTooMuchToCheck is that a served copy of a key log asks for more checking
// than one copy is given. Such a copy counts as one that was not read.
var ErrTooMuchToCheck = errors.New("the copy asks for more checking than one key log is given")

// ServedCopy is a key log as somebody serves it, with the conflicting events
// kept beside it. It is decoded within the bounds above, and holds of each
// record only what is read of one: its signed bytes, its controller signatures,
// its witness receipts, and its digest where it has no bytes. Nothing in it is
// verified.
type ServedCopy struct {
	KEL         []map[string]interface{}
	Conflicting []map[string]interface{}
}

// UnmarshalJSON reads {"kel": [...], "conflicting": [...]}, or fails with
// ErrTooMuchToCheck.
func (c *ServedCopy) UnmarshalJSON(b []byte) error {
	var in struct {
		KEL         atMost[servedRecord] `json:"kel"`
		Conflicting atMost[servedRecord] `json:"conflicting"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	out := ServedCopy{KEL: asRecords(in.KEL), Conflicting: asRecords(in.Conflicting)}
	signatures, work := 0, int64(0)
	for _, list := range [][]map[string]interface{}{out.KEL, out.Conflicting} {
		for _, rec := range list {
			n := len(drivers.RecordSignatures(rec))
			raw, _ := rec["raw_bytes_b64"].(string)
			signatures += n
			work += int64(n) * int64(base64.StdEncoding.DecodedLen(len(raw)))
		}
	}
	if signatures > maxCopySignatures || work > maxCopyWork {
		return ErrTooMuchToCheck
	}
	*c = out
	return nil
}

// servedRecord is what is read of one served record.
type servedRecord struct {
	RawBytesB64     string         `json:"raw_bytes_b64"`
	CesrSignature   string         `json:"cesr_signature"`
	CesrSignatures  atMost[string] `json:"cesr_signatures"`
	Signatures      atMost[string] `json:"signatures"`
	Digest          string         `json:"d"`
	WitnessReceipts atMost[struct {
		Witness       string `json:"witness"`
		CesrSignature string `json:"cesr_signature"`
	}] `json:"witness_receipts"`
}

// asRecords is served records in the form the rest of the core reads them.
func asRecords(served []servedRecord) []map[string]interface{} {
	if served == nil {
		return nil
	}
	out := make([]map[string]interface{}, 0, len(served))
	for _, s := range served {
		rec := map[string]interface{}{}
		for field, v := range map[string]string{
			"raw_bytes_b64": s.RawBytesB64, "cesr_signature": s.CesrSignature, "d": s.Digest,
		} {
			if v != "" {
				rec[field] = v
			}
		}
		for field, list := range map[string][]string{
			"cesr_signatures": s.CesrSignatures, "signatures": s.Signatures,
		} {
			if sigs := nonEmpty(list); len(sigs) > 0 {
				rec[field] = sigs
			}
		}
		var receipts []interface{}
		for _, r := range s.WitnessReceipts {
			if r.Witness != "" && r.CesrSignature != "" {
				receipts = append(receipts, map[string]interface{}{
					"witness": r.Witness, "cesr_signature": r.CesrSignature})
			}
		}
		if receipts != nil {
			rec["witness_receipts"] = receipts
		}
		out = append(out, rec)
	}
	return out
}

// atMost is a list that is decoded one element at a time and refused at the
// first one past maxCopySignatures, so one list takes no more memory than
// that many elements.
type atMost[T any] []T

// UnmarshalJSON reads a JSON list. Anything else is read as no list, and an
// element, or a field of one, that is of another type is left empty.
func (l *atMost[T]) UnmarshalJSON(b []byte) error {
	*l = nil
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return err
	}
	out := atMost[T]{}
	for dec.More() {
		if len(out) == maxCopySignatures {
			return ErrTooMuchToCheck
		}
		var v T
		var otherType *json.UnmarshalTypeError
		if err := dec.Decode(&v); err != nil && !errors.As(err, &otherType) {
			return err
		}
		out = append(out, v)
	}
	*l = out
	return nil
}

// VerifiedCopy is a served copy of aid's key log as verified records, or nil and
// why it is not one. The signatures are checked over the bytes as served, one
// event at a time up to the first that does not verify (signedInOrder), and only
// a log they hold for is built into records, so nothing is made of what aid did
// not sign.
func VerifiedCopy(aid string, served []map[string]interface{}) ([]map[string]interface{}, string) {
	const noBytes = "its copy carries no signed bytes"
	if len(served) == 0 {
		return nil, noBytes
	}
	// Only the bytes and signatures the records will be built with are checked.
	signed := make([]map[string]interface{}, 0, len(served))
	for _, rec := range served {
		if raw, _ := rec["raw_bytes_b64"].(string); raw == "" {
			return nil, noBytes
		}
		bare := map[string]interface{}{"raw_bytes_b64": rec["raw_bytes_b64"], "cesr_signature": rec["cesr_signature"]}
		if sigs := drivers.RecordSignatures(rec); len(sigs) > 1 {
			bare["cesr_signatures"] = sigs
		}
		signed = append(signed, bare)
	}
	if _, why := signedInOrder(aid, signed); why != "" {
		return nil, why
	}
	rebuilt, ok := drivers.RecordsFromVerifiedBytes(signed)
	if !ok {
		return nil, noBytes
	}
	return rebuilt, ""
}

// shortestName is the length of the shortest key, digest or witness identifier
// in CESR: 32 bytes under a code of one character.
const shortestName = 44

// ErrAnotherIdentity is that a key log is not the log of the identity asked about.
var ErrAnotherIdentity = errors.New("it is the log of another identity")

// signedInOrder is the key state records leave in force as aid's signed key
// log, or nil and why they are not one. It takes the log signedKeyLog takes and
// finds the same state, but through inOrder.
//
// It refuses one thing more: an event that commits to a digest shorter than any
// in CESR. keri-go reads a digest of next keys only when a key opens it, which
// none can here.
func signedInOrder(aid string, records []map[string]interface{}) (*keri.KeyState, string) {
	msgs, err := drivers.SignedMessagesFromRecords(records)
	if err != nil {
		return nil, "it cannot be checked as a signed key log: " + err.Error()
	}
	state, err := inOrder(aid, msgs, func(ev *keri.Event) string {
		if shortIn(ev.NextDigest) {
			return "it commits to a digest that is none"
		}
		return WhyNoEvent(ev)
	})
	switch {
	case errors.Is(err, ErrAnotherIdentity):
		return nil, err.Error()
	case err != nil:
		return nil, "it is not a valid signed key log: " + err.Error()
	}
	return state, ""
}

// VerifyInOrder verifies messages, each an event with its signatures, as aid's
// signed key log, and returns the key state it leaves in force. It judges a log
// as keri.ValidateSignedKEL does, but one event at a time, and stops at the
// first that does not verify or, with ErrAnotherIdentity, is not aid's. So
// nothing after what aid signed is checked or kept. With the error comes the
// state after the events before that one, which do verify; nil if there are none.
func VerifyInOrder(aid string, messages [][]byte) (*keri.KeyState, error) {
	return inOrder(aid, messages, WhyNoEvent)
}

// inOrder is VerifyInOrder with what an event is refused for before it is
// verified: refused says why, or nothing.
func inOrder(aid string, messages [][]byte, refused func(*keri.Event) string) (*keri.KeyState, error) {
	if len(messages) == 0 {
		return nil, errors.New("an empty log establishes no identity")
	}
	var state *keri.KeyState
	for i, m := range messages {
		// The event ends at the last brace: no attachment has one.
		if ev, err := keri.ParseEvent(m[:bytes.LastIndexByte(m, '}')+1]); err == nil {
			if why := refused(ev); why != "" {
				return state, fmt.Errorf("event %d: %s", i, why)
			}
		}
		v, err := keri.VerifyEvent(state, m)
		if err != nil {
			return state, fmt.Errorf("event %d: %w", i, err)
		}
		if state = v.State; state.Identifier() != aid {
			return nil, fmt.Errorf("%w: %s, not %s", ErrAnotherIdentity, state.Identifier(), aid)
		}
	}
	return state, nil
}

// mostFields is the most fields an event has: a rotation's.
const mostFields = 14

// WhyNoEvent is why ev cannot be an event of a key log, or nothing: it has more
// fields than any has, or lists a key or a witness shorter than any in CESR.
// keri-go refuses every such event too, with a reason for each field or name.
func WhyNoEvent(ev *keri.Event) string {
	switch {
	case len(ev.Fields) > mostFields:
		return "it has more fields than any event"
	case shortIn(ev.Keys, ev.Witnesses, ev.WitnessCut, ev.WitnessAdd):
		return "it lists a key or a witness that is none"
	}
	return ""
}

// shortIn is whether one of the lists holds a name shorter than shortestName.
func shortIn(lists ...[]string) bool {
	for _, names := range lists {
		for _, name := range names {
			if len(name) < shortestName {
				return true
			}
		}
	}
	return false
}
