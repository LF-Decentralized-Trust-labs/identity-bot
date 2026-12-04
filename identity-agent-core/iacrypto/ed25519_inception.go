package iacrypto

import (
	"encoding/base64"
	"encoding/json"
	"fmt"

	keri "github.com/grapeid/keri-go"
)

// Ed25519InceptionResult mirrors the keripy driver response shape for a plain
// (single-sig ed25519) inception.
type Ed25519InceptionResult struct {
	AID            string                 `json:"aid"`
	SAID           string                 `json:"said"`
	InceptionEvent map[string]interface{} `json:"inception_event"`
	RawBytesB64    string                 `json:"raw_bytes_b64"`
	PublicKey      string                 `json:"public_key"`      // CESR verkey (D…)
	NextKeyDigest  string                 `json:"next_key_digest"` // Blake3 QB64 (E…)
	// PostQuantumNextKeyDigest is the commitment beside it, empty for an
	// identifier of the earlier scheme.
	PostQuantumNextKeyDigest string `json:"post_quantum_next_key_digest,omitempty"`
}

// BuildEd25519Inception builds the founding event of a pairwise identifier
// made from one Ed25519 key: the key in force, and two next-key digests, the
// classical next key's first and the post-quantum next key's commitment
// beside it, with the next threshold "1". It is self-addressing, with no
// witnesses and nothing anchored, and keri-go builds it.
//
// An identifier is the digest of its founding event, so a founding event that
// does not commit to a post-quantum key leaves that identifier's first change
// of key unprotected for good: it cannot be added later. That is why the
// post-quantum digest is not optional here. postQuantumNextDigest is the
// commitment PostQuantumNextKey.Digest gives, under the code E.
//
// The key derivation contract (contracts/key-derivation/key-derivation.md)
// fixes these bytes for a relationship with a named party, and its vectors
// hold this builder and the engine's to them byte for byte.
func BuildEd25519Inception(pubRaw32, nextPubRaw32 []byte, postQuantumNextDigest string) (*Ed25519InceptionResult, error) {
	if len(postQuantumNextDigest) != 44 || postQuantumNextDigest[0] != 'E' {
		return nil, fmt.Errorf("a founding event commits to a post-quantum next key: its digest is "+
			"44 characters under the code E, not %q", postQuantumNextDigest)
	}
	return buildEd25519Inception(pubRaw32, nextPubRaw32, postQuantumNextDigest)
}

// BuildEd25519InceptionOfAnEarlierScheme builds the founding event pairwise
// identifiers had before every founding event committed to a post-quantum
// key: one next-key digest and nothing else. It is for relationships of the
// earlier scheme (scheme 0 of the key derivation contract): building the
// identifier of one again from its keys, and the sign-in store, which still
// makes its relationships that way until it moves to the contract.
func BuildEd25519InceptionOfAnEarlierScheme(pubRaw32, nextPubRaw32 []byte) (*Ed25519InceptionResult, error) {
	return buildEd25519Inception(pubRaw32, nextPubRaw32, "")
}

func buildEd25519Inception(pubRaw32, nextPubRaw32 []byte, postQuantumNextDigest string) (*Ed25519InceptionResult, error) {
	verkey, err := ed25519VerferQB64(pubRaw32)
	if err != nil {
		return nil, err
	}
	nextVerkey, err := ed25519VerferQB64(nextPubRaw32)
	if err != nil {
		return nil, err
	}
	// The pre-rotation commitment is a digest of the next key's qb64 TEXT, not
	// of its raw bytes. Both are 32-byte Blake3 digests and both look correct;
	// only one is the value every other implementation computes when it
	// validates a rotation, and a commitment to the wrong representation makes
	// the identity unrotatable everywhere except here.
	nextDigest, err := keri.NextDigest(nextVerkey)
	if err != nil {
		return nil, err
	}

	// Built with keri-go rather than this package's own serialiser. Two KERI
	// implementations in one codebase is the arrangement keri-go exists to end:
	// an identifier is a digest of its own event, so a single byte of drift
	// produces an identity nobody recognises, and nothing fails until something
	// real is attempted.
	in := keri.InceptionInput{
		Keys:        []string{verkey},
		NextDigests: []string{nextDigest},
		// This application's identities are self-addressing whatever the key
		// count, matching what the Python driver has always produced.
		Derivation: "self-addressing",
	}
	if postQuantumNextDigest != "" {
		// Two next keys, the classical one first. The builder's next threshold
		// for two is "1", which the contract's vectors hold it to.
		in.NextDigests = append(in.NextDigests, postQuantumNextDigest)
	}
	raw, err := keri.BuildInception(in)
	if err != nil {
		return nil, err
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		return nil, err
	}
	var event map[string]interface{}
	if err := json.Unmarshal(raw, &event); err != nil {
		return nil, err
	}

	return &Ed25519InceptionResult{
		AID:                      ev.Identifier,
		SAID:                     ev.SAID,
		InceptionEvent:           event,
		RawBytesB64:              base64.StdEncoding.EncodeToString(raw),
		PublicKey:                verkey,
		NextKeyDigest:            nextDigest,
		PostQuantumNextKeyDigest: postQuantumNextDigest,
	}, nil
}
