package keyevent

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"

	"identity-agent-core/iacrypto"
)

func TestAFoundingEventReadsAsOneAndJSONThatLooksLikeItDoesNot(t *testing.T) {
	pub := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	next := ed25519.NewKeyFromSeed(append(make([]byte, 31), 1)).Public().(ed25519.PublicKey)
	icp, err := iacrypto.BuildEd25519InceptionOfAnEarlierScheme(pub, next)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(icp.RawBytesB64)
	if !ReadsAsOne(raw) {
		t.Fatal("a founding event does not read as a key event")
	}
	for _, s := range []string{
		`{"v":"IALOGIN10JSON","t":"login-assertion","d":"E","i":"E","s":"0"}`,
		`{"v":"VOUCH1","action":"sign_org"}`,
		`{"backup_seal_public_key_b64":"","invite_token":"t","role":"redeem_signer_invite"}`,
		`{"v":"KEI10JSON000000_"}`,
		`{"note":"twelve bytes in","v":"KERI10JSON000000_"}`,
	} {
		if ReadsAsOne([]byte(s)) {
			t.Errorf("%s reads as a key event", s)
		}
	}
	// Any KERI message near the start is taken for one, in any serialisation:
	// a key that must not sign key events must not sign these either.
	for _, s := range []string{
		`{"v":"KERI10JSON000000_","t":"exn","d":"E"}`,
		"\xa1av\x71KERI10CBOR000000_",
		`{"vv":"KERI10MGPK000000_"}`,
		`{"v":"KERICAAJSONAAAA.","t":"icp"}`,
		`{"v":"KERICAACAAJSONAAEt.","t":"icp"}`,
	} {
		if !ReadsAsOne([]byte(s)) {
			t.Errorf("%s does not read as a KERI message", s)
		}
	}
}
