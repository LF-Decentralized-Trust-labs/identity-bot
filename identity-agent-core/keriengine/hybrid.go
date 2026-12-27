package keriengine

import (
	"fmt"

	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"

	keri "github.com/grapeid/keri-go"
)

// ErrNoPostQuantumCodes is the refusal of a post-quantum key in a build that
// cannot read one: CESR has assigned no code for it yet. It is iacrypto's, so
// every path that would publish such a key refuses with the same error.
var ErrNoPostQuantumCodes = iacrypto.ErrNoPostQuantumCodes

// CreateHybridInception founds an identity holding classical and post-quantum
// keys together.
//
// The keys are generated here, in this process, which is the difference that
// matters. The Python driver's version fills the post-quantum fields with
// random bytes and says so in its own docstring — random bytes are not a public
// key, there is no private half, and nothing can ever sign with them. An
// identity founded that way carries a post-quantum key it can never use.
//
// There is no way to ask it for fixed material. Fixed material has a private
// half anyone can rebuild from its seed, so an identity founded on it would
// belong to everyone; it is for test vectors only
// (iacrypto.SyntheticHybridKeyMaterial).
//
// It names a post-quantum key in k, under a code CESR has not assigned, so only
// a build with keri-go's kerigo_pqtest tag can read the event. Any other build
// refuses here rather than found an identity whose log no verifier accepts.
func (e *Engine) CreateHybridInception(name string) (*drivers.DriverHybridInceptionResponse, error) {
	if !keri.PostQuantumTestCodes() {
		return nil, ErrNoPostQuantumCodes
	}
	material, secrets, err := iacrypto.GenerateHybridKeyMaterial()
	if err != nil {
		return nil, fmt.Errorf("generating hybrid key material: %w", err)
	}

	result, err := iacrypto.BuildHybridInception(material)
	if err != nil {
		return nil, fmt.Errorf("building the hybrid inception: %w", err)
	}

	// A real hybrid identity's secrets are written to the caller's store before
	// the identity is reported as created.
	//
	// Generating them and dropping them would produce exactly the failure this
	// method exists to fix: an identity founded on post-quantum keys that
	// nothing can ever sign with. It would also publish a pre-rotation
	// commitment the identity cannot satisfy, so it could never rotate either —
	// and unlike a lost signing key, that cannot be recovered from, because the
	// commitment is already in the log.
	//
	// The store belongs to the caller and lives on the controller device; the
	// engine writes through to it and keeps nothing.
	if e.secrets == nil {
		return nil, fmt.Errorf("no secret store was configured, so the private half of this " +
			"identity would be generated and immediately lost. That identity could never " +
			"sign and could never rotate. Construct the engine with NewWithSecretStore")
	}
	label := name
	if label == "" {
		label = result.AID
	}
	if err := iacrypto.StoreHybridSecrets(e.secrets, label, secrets); err != nil {
		return nil, fmt.Errorf("storing the identity's private material: %w", err)
	}

	raw, err := iacrypto.DecodeBase64(result.RawBytesB64)
	if err != nil {
		return nil, fmt.Errorf("the hybrid inception this engine built is not readable: %w", err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		return nil, fmt.Errorf("the hybrid inception does not parse as a KERI event: %w", err)
	}
	first, err := entry(raw)
	if err != nil {
		return nil, err
	}

	if name == "" {
		name = result.AID
	}
	e.state.holdAsGiven(&identity{
		Name:            name,
		AID:             result.AID,
		PublicKey:       result.PublicKey,
		NextKeyDigest:   result.NextKeyDigest,
		Witnesses:       ev.Witnesses,
		Toad:            witnessThreshold(ev),
		SN:              0,
		LastSAID:        result.SAID,
		KEL:             []kelEntry{first},
		Registries:      map[string]*registry{},
		HistoryVerified: true,
	})

	return &drivers.DriverHybridInceptionResponse{
		AID:            result.AID,
		SAID:           result.SAID,
		InceptionEvent: result.InceptionEvent,
		RawBytesB64:    result.RawBytesB64,
		CipherSuite:    result.CipherSuite,
		PublicKey:      result.PublicKey,
		NextKeyDigest:  result.NextKeyDigest,
	}, nil
}
