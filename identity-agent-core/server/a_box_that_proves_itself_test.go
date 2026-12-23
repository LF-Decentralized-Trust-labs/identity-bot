package server

import (
	"encoding/base64"
	"testing"

	"identity-agent-core/iacrypto"
)

// The attestation a stand-in box offers, and what makes it acceptable.
//
// Before this existed, the handler tests sent allow_unattested and their fake
// boxes proved nothing — so every test about WHO owns a machine, or which
// identity may claim it, ran down a path production no longer has. Removing the
// flag is what forced them onto the real one, and this is the smallest way to
// put them there: a report bound to the keys the box offered, a measurement the
// owner accepts, and a chain verifier standing in for AMD.
//
// It substitutes the verifier, never the requirement. A test that wants a box
// adopted has to hand over a report, exactly as a real box does.
func aBoxThatProvesItself(t *testing.T, publicKey, backupSigningKey string) string {
	t.Helper()
	bound, err := iacrypto.PairingOfferBinding(publicKey, backupSigningKey)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(syntheticReport(bound, stubBoxMeasurement))
}
