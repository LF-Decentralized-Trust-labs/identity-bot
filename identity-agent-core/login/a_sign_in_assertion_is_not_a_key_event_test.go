package login

import (
	"testing"

	keri "github.com/grapeid/keri-go"
)

// The bytes a person signs to sign in carry a "v", a "t", a "d" and an "i",
// as a key event does. A KERI parser must still not read them as one: they
// open with no KERI version string, and "login-assertion" is no KERI message
// type. That holds even when the assertion's fields are chosen to look like
// an inception, which is the case a caller reading untrusted bytes meets.
func TestASignInAssertionIsNotReadAsAKeyEvent(t *testing.T) {
	a := Assertion{
		V: "IALOGIN10JSON", T: "login-assertion", D: "EDigestOfTheAssertion00000000000000000000000",
		I: "DK8Go-MpFxTk81bBnJsVzRlR7G5mYqp3vgdUfyiTgzQd", Audience: "https://site.example",
		Nonce: "n", Dt: "2026-01-01T00:00:00Z", Disclosures: map[string]string{},
		PresentedACDCs: []interface{}{},
	}
	shaped := a
	shaped.T = "icp"
	for name, body := range map[string]string{
		"as signed":                       canonicalAssertionBody(a),
		"with an inception's type":        canonicalAssertionBody(shaped),
		"with a KERI version string late": `{"t":"icp","v":"KERI10JSON000000_","i":"` + a.I + `"}`,
	} {
		if ev, err := keri.ParseEvent([]byte(body)); err == nil {
			t.Errorf("%s: a sign-in assertion read as a key event of type %q: %s", name, ev.Ilk, body)
		}
	}
}
