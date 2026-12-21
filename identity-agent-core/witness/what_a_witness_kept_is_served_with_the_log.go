package witness

import (
	"encoding/json"
	"fmt"

	"identity-agent-core/internal/boundedread"
)

// maxConflictsServed is the most kept conflicting events one answer carries.
// One is proof on its own, so a reader loses nothing by not being handed the
// rest, and an identity cannot make each read of its log cost more by signing
// more of them.
const maxConflictsServed = 8

// ConflictsServedWith is what this witness kept as evidence against the log it
// holds for signerAID, in the shape GET /witness/kel/{aid} answers it in
// (witnessproto.KelLogContractFixture): each event as its controller published
// it, with every signature that verified. kel is the log it is served beside.
//
// An event whose rival a recovery rotation has since replaced is not among
// them: the rotation settled that place, and an honest recovery is not a fork.
//
// The first always goes, and the others while the whole answer stays within
// boundedread.Document, so that they never make unreadable an answer that the
// log and the first one leave readable.
func (s *Service) ConflictsServedWith(signerAID string, kel []map[string]interface{}) ([]map[string]interface{}, error) {
	kept, err := s.Store.StandingKelConflicts(signerAID, maxConflictsServed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStoreUnreadable, err)
	}
	out := make([]map[string]interface{}, 0, len(kept))
	if len(kept) == 0 {
		return out, nil
	}
	log, err := json.Marshal(kel)
	if err != nil {
		return nil, err
	}
	// 1 KiB for the answer's other fields.
	room := int(boundedread.Document) - len(log) - 1<<10
	for _, c := range kept {
		rec := map[string]interface{}{
			"sequence_number": c.SequenceNum,
			"said":            c.EventSAID,
			"raw_bytes_b64":   c.RawBytesB64,
			"cesr_signatures": c.Signatures,
		}
		if len(c.Signatures) > 0 {
			rec["cesr_signature"] = c.Signatures[0]
		}
		b, err := json.Marshal(rec)
		if err != nil {
			return nil, err
		}
		room -= len(b) + 1
		if room < 0 && len(out) > 0 {
			break
		}
		out = append(out, rec)
	}
	return out, nil
}
