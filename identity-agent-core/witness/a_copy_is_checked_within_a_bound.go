package witness

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"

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
// first one past maxCopySignatures, so what it takes in memory is bounded by
// that and not by how small its elements are.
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
// why it is not one. The signatures are checked over the bytes as served, and
// only a log they hold for is built into records, so nothing is made of what
// aid did not sign.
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
	if _, why := signedKeyLog(aid, signed); why != "" {
		return nil, why
	}
	rebuilt, ok := drivers.RecordsFromVerifiedBytes(signed)
	if !ok {
		return nil, noBytes
	}
	return rebuilt, ""
}
