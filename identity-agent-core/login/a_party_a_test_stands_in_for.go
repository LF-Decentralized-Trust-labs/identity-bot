package login

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"identity-agent-core/keyderivation"
)

// PartyForATest is a verified party for a test that stands up no key log for
// the party it names. It panics in anything but a test binary
// (testing.Testing), so production code cannot make a relationship with a
// party it did not verify through it.
func PartyForATest(name string) VerifiedParty {
	if !testing.Testing() {
		panic("login.PartyForATest is for tests only: a relationship is made with a party VerifyParty verified")
	}
	return VerifiedParty{context: IdentifierForATest(name)}
}

// IdentifierForATest is name where it is a well-formed identifier, and
// otherwise a well-formed identifier standing for the short word a test
// names a site with: the identifier the relationship with PartyForATest(name)
// is kept under.
func IdentifierForATest(name string) string {
	if keyderivation.Check(keyderivation.NamedParty, 0, []byte(name), keyderivation.Ed25519, 0) == nil {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	return "EA" + base64.RawURLEncoding.EncodeToString(sum[:])[:42]
}
