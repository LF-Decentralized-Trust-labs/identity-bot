package relayproto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"

	keri "github.com/grapeid/keri-go"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/relayproto/signingkey"
)

// CurrentKey reads a signed key event log (a CESR stream) and returns the one
// signing key it names now for aid. It is the single answer to "which key may
// speak for this identifier" that a relay, a mailbox or any other service
// provider uses, so the rules below cannot drift between them:
//
//   - the log is at most MaxKELBytes and MaxKELEvents;
//   - keri-go validates every event and its signatures;
//   - the log is aid's: its inception derives aid;
//   - it names a signing key (signingkey.TheSigningKey: the one key whose signature alone
//     meets the signing threshold, and without which the other keys do not),
//     an Ed25519 key that is a point of the curve in its canonical encoding
//     and not of small order.
//
// One key, not one of several: a service enrols a single signer. A log whose
// threshold no one key meets alone, or that any of two keys meets alone, is
// refused, because taking one member of a group as the whole group would make
// its threshold mean nothing. An organisation's log, whose owners' keys carry
// no weight in its signing threshold, enrols its machine's key.
func CurrentKey(aid string, kel []byte) (ed25519.PublicKey, error) {
	if len(kel) == 0 {
		return nil, fmt.Errorf("no key event log was given for %q", aid)
	}
	if len(kel) > MaxKELBytes {
		return nil, fmt.Errorf("the key event log is larger than %d bytes", MaxKELBytes)
	}
	messages, err := keri.ParseKELStream(kel)
	if err != nil {
		return nil, fmt.Errorf("the key event log is not readable: %w", err)
	}
	if len(messages) > MaxKELEvents {
		return nil, fmt.Errorf("the key event log has %d events; the limit is %d", len(messages), MaxKELEvents)
	}
	state, err := keri.ValidateSignedKEL(messages)
	if err != nil {
		return nil, fmt.Errorf("the key event log does not verify: %w", err)
	}
	if state.Identifier != aid {
		return nil, fmt.Errorf("the key event log is %q's, not %q's", state.Identifier, aid)
	}
	kt, err := SigningThresholdInForce(messages)
	if err != nil {
		return nil, err
	}
	key, err := signingkey.TheSigningKey(state.Keys, kt)
	if err != nil {
		return nil, fmt.Errorf("%q has no one signing key a service can enrol: %w", aid, err)
	}
	raw, err := keri.MatterRaw(keri.CodeEd25519, key, ed25519.PublicKeySize)
	if err != nil {
		return nil, fmt.Errorf("%q's signing key is not an Ed25519 key: %w", aid, err)
	}
	// keri-go already refuses an off-curve, non-canonical or small-order key
	// when it reads one; the rule is applied here as well so the key this
	// function hands out is a point whatever route it took.
	if err := keri.CheckEd25519PublicKey(raw); err != nil {
		return nil, fmt.Errorf("%q's signing key is not a usable Ed25519 key: %w", aid, err)
	}
	return ed25519.PublicKey(raw), nil
}

// LogExtends reports whether log holds every event base holds, in the same
// order, and possibly more after them: the rule for accepting a newer log in
// place of one already held. A log that rewrites history extends nothing.
// Events are compared as keri-go reads them, by sequence number, type and
// SAID, never as bytes, so a log that gained a receipt or was re-serialised
// still extends the one it came from. An empty base is extended by anything.
func LogExtends(log, base []byte) bool { return logExtends(log, base) }

// SigningThresholdInForce is the kt of the last establishment event of a
// log keri-go has already verified (messages as keri.ParseKELStream gives
// them), read from that event's own bytes.
func SigningThresholdInForce(messages [][]byte) (json.RawMessage, error) {
	var kt json.RawMessage
	for _, m := range messages {
		var ev struct {
			T  string          `json:"t"`
			Kt json.RawMessage `json:"kt"`
		}
		if err := json.NewDecoder(bytes.NewReader(m)).Decode(&ev); err != nil {
			return nil, fmt.Errorf("an event of the key event log is not readable: %w", err)
		}
		switch ev.T {
		case "icp", "rot", "dip", "drt":
			kt = ev.Kt
		}
	}
	if len(kt) == 0 {
		return nil, fmt.Errorf("the key event log puts no signing threshold in force")
	}
	return kt, nil
}
