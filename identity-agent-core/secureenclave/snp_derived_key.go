package secureenclave

import (
	"golang.org/x/crypto/hkdf"

	"crypto/sha512"
	"io"
)

// A KEY ONLY THIS SOFTWARE, LAUNCHED THIS WAY, ON THIS PROCESSOR, CAN DERIVE.
//
// The processor will hand a guest a key derived from secrets it holds and from
// facts about how the guest was launched. Nothing outside the guest can ask for
// it: the request is made from inside, and the host is outside the boundary by
// construction. So a key derived here can encrypt something the operator cannot
// read, without anybody having to store a key anywhere the operator can reach.
//
// Which launch facts the key is bound to is the entire security property, and
// it is stated, input by input, at sealedKeyFields (snp_guest_messages.go): the
// launch measurement and the guest policy, on this chip's own key.

// DerivedKeySize is what the firmware returns, and what every key derived from
// it is cut to.
const DerivedKeySize = 32

// askFirmwareForKey sends one MSG_KEY_REQ and returns the MSG_KEY_RSP payload.
// It is the platform's (askFirmwareForKeyHere); a test in this package stands
// a firmware in its place, so the request made and the answer read are tested
// on any machine.
var askFirmwareForKey = askFirmwareForKeyHere

// DeriveKey asks the processor for a key bound to this software and the way it
// was launched.
//
// The same software, launched with the same policy on the same processor, gets
// the same key every time, and a different launch gets a different key. That is
// what lets an instance encrypt its own storage with no key stored anywhere: it
// asks again on the next boot.
//
// purpose separates keys that must not be the same. The firmware returns one
// key per request, so two uses deriving "the" key would share it, and a
// weakness in one would be a weakness in the other.
func DeriveKey(purpose string) ([]byte, error) {
	req := sealedKeyRequest()
	rsp, err := askFirmwareForKey(&req)
	if err != nil {
		return nil, err
	}
	defer wipe(rsp)

	firmwareKey, err := firmwareKeyFrom(rsp)
	if err != nil {
		return nil, err
	}
	defer wipe(firmwareKey)
	return deriveForPurpose(firmwareKey, purpose), nil
}

// deriveForPurpose separates one firmware key into several.
//
// The firmware returns the same key for the same request, so every use that
// asked it directly would share one key. Then a weakness anywhere — a key
// recovered from a log, a scheme broken later — is a weakness everywhere, and
// two uses that should have been independent are not.
//
// HKDF with the purpose as info, so the derived keys are independent and each
// one is reproducible from the same firmware key on the next boot. That
// reproducibility is the whole point: nothing is stored, it is asked for again.
func deriveForPurpose(firmwareKey []byte, purpose string) []byte {
	out := make([]byte, DerivedKeySize)
	r := hkdf.New(sha512.New384, firmwareKey, nil, []byte("IA-SNP-DERIVE-V1\n"+purpose))
	if _, err := io.ReadFull(r, out); err != nil {
		// HKDF cannot fail for this output length; a failure here would mean
		// the standard library is broken, and returning a short key would be
		// worse than any panic.
		panic("deriving a key from the firmware key failed: " + err.Error())
	}
	return out
}

// wipe overwrites key material this code holds once it is no longer needed.
// Not a guarantee, since the runtime may have copied it, but the copy held here
// is the one this code can do something about.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
