package ownership

import (
	_ "embed"
	"encoding/json"
	"errors"
)

// preparedVectors are prepared foundings and what the check makes of each:
// the file another implementation tests itself against. It ships inside this
// module so a Go implementation reads the same file instead of keeping a copy.
//
//go:embed prepared-founding-vectors.json
var preparedVectors []byte

// PreparedVectorSet is the published set of prepared-founding vectors.
type PreparedVectorSet struct {
	About string `json:"about"`
	// Seeds are the 32-byte Ed25519 seeds (RFC 8032), lowercase hex, of every
	// key that signs an event in the cases, or is offered in one, by a label.
	Seeds map[string]string `json:"seeds"`
	// Witnesses are the witnesses the cases name or accept, by a label.
	Witnesses map[string]VectorWitness `json:"witnesses"`
	Cases     []PreparedVectorCase     `json:"cases"`
}

// PreparedVectorCase is one prepared founding, what the device expects of it,
// and the result.
type PreparedVectorCase struct {
	Label string `json:"label"`
	Why   string `json:"why"`
	// Prepared is the signed message the machine returned: the event's JSON
	// followed by its attached controller signatures, as text.
	Prepared string `json:"prepared"`
	// Expected is what the owner's device expects.
	Expected PreparedVectorExpected `json:"expected"`
	Expect   PreparedVectorResult   `json:"expect"`
}

// PreparedVectorExpected is an Expected as the file writes it.
type PreparedVectorExpected struct {
	Key     string `json:"key"`
	NextKey string `json:"next_key"`
	// NextPostQuantumDigest is the post-quantum next digest the machine
	// offered, when it offered one.
	NextPostQuantumDigest string      `json:"next_post_quantum_digest,omitempty"`
	Owner                 string      `json:"owner"`
	Witnesses             WitnessRule `json:"witnesses"`
}

// PreparedVectorResult is the outcome a case must give: the refusal's code,
// or, for a founding that passes, what it names.
type PreparedVectorResult struct {
	Refusal   string   `json:"refusal,omitempty"`
	Machine   string   `json:"machine,omitempty"`
	Witnesses []string `json:"witnesses,omitempty"`
	Threshold *int     `json:"threshold,omitempty"`
}

// Check runs the case through CheckPreparedFounding.
func (c PreparedVectorCase) Check() PreparedVectorResult {
	got, err := CheckPreparedFounding([]byte(c.Prepared), Expected{
		Key: c.Expected.Key, NextKey: c.Expected.NextKey, NextPostQuantumDigest: c.Expected.NextPostQuantumDigest,
		Owner: c.Expected.Owner, Witnesses: c.Expected.Witnesses,
	})
	if err != nil {
		var r *Refusal
		if errors.As(err, &r) {
			return PreparedVectorResult{Refusal: r.Code()}
		}
		return PreparedVectorResult{Refusal: "caller_error: " + err.Error()}
	}
	threshold := got.Threshold
	return PreparedVectorResult{Machine: got.Machine, Witnesses: got.Witnesses, Threshold: &threshold}
}

// PreparedVectors returns the published prepared-founding vectors.
func PreparedVectors() (*PreparedVectorSet, error) {
	var v PreparedVectorSet
	if err := json.Unmarshal(preparedVectors, &v); err != nil {
		return nil, err
	}
	return &v, nil
}
