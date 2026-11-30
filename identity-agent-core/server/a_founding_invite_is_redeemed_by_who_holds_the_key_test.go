package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"identity-agent-core/asset"
	"identity-agent-core/drivers"
	"identity-agent-core/drivers/driverfake"
	"identity-agent-core/iacrypto"
	"identity-agent-core/login"

	"github.com/go-chi/chi/v5"
)

// Redeeming a founding invite proves control of the identity it names.
//
// The invite token travels in a link or a QR code, and the identifier the
// organisation's inception names as its owner is public: the inception is its
// identifier's own content. So the token and the identifier together are
// something a third party can hold, and a redeem that asked for nothing more
// sealed whatever key came with them. These run through the real route, with a
// real key log and a real signature checked by the real KERI engine.

// aPairwiseIdentity is an identity of the kind an owner's device mints for one
// relationship: an inception it signed itself, and nothing after it.
type aPairwiseIdentity struct {
	seed []byte
	aid  string
	key  string
	kel  []map[string]interface{}
}

func aPairwiseIdentityFrom(t *testing.T, b byte) aPairwiseIdentity {
	t.Helper()
	seed := seedOf(b)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	next := ed25519.NewKeyFromSeed(seedOf(b + 100)).Public().(ed25519.PublicKey)
	icp, err := iacrypto.BuildEd25519Inception(pub, next)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(icp.RawBytesB64)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := login.SignString(string(raw), seed)
	if err != nil {
		t.Fatal(err)
	}
	return aPairwiseIdentity{
		seed: seed, aid: icp.AID, key: iacrypto.VerkeyQB64(pub),
		kel: []map[string]interface{}{{"raw_bytes_b64": icp.RawBytesB64, "cesr_signature": sig}},
	}
}

// redeemBody is what an owner's device sends to redeem token as id, signed by
// signer and presenting id's key log. An honest device signs as itself.
func redeemBody(t *testing.T, token string, id aPairwiseIdentity, signer []byte) map[string]interface{} {
	t.Helper()
	a := SignerAcceptance{
		InviteToken:   token,
		PairwiseAID:   id.aid,
		PublicKey:     id.key,
		NextPublicKey: "DNEXTKEYNOTCHECKEDHERE",
	}
	sig, err := login.SignString(string(SignerRedeemSigningInput(a)), signer)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]interface{}{
		"pairwise_aid":    a.PairwiseAID,
		"public_key":      a.PublicKey,
		"next_public_key": a.NextPublicKey,
		"vouch_sig":       "a vouch the founding path does not read",
		"owner_kel":       id.kel,
		"owner_signature": sig,
	}
}

// anOrganisationAnchoring is an organisation whose inception names owner, with
// nothing sealed yet, the given founding invites outstanding, and the real
// KERI engine checking every key log presented to it.
func anOrganisationAnchoring(t *testing.T, owner string, tokens ...string) (*CoreServer, http.Handler) {
	t.Helper()
	s := serverWithIdentity(t, "EORG")
	real := startedEngine(t)
	s.KeriDriver = &driverfake.Engine{
		GetKelFunc: func(string) (*drivers.DriverKelResponse, error) {
			return &drivers.DriverKelResponse{AID: "EORG", KEL: []map[string]interface{}{{
				"t": "icp", "i": "EORG",
				"a": []interface{}{map[string]interface{}{"i": owner, "s": "0", "d": owner}},
			}}}, nil
		},
		ValidateKELFunc:      real.ValidateKEL,
		ValidateKELBytesFunc: real.ValidateKELBytes,
	}
	st, err := asset.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.assetHandler = &asset.Handler{Store: st}
	for _, tok := range tokens {
		if err := st.CreateEmployeeInvite(asset.EmployeeInvite{
			Token: tok, Role: "Super Admin", IsSigner: true}); err != nil {
			t.Fatal(err)
		}
	}
	r := chi.NewRouter()
	r.Route("/api", func(r chi.Router) { s.mountSignerRoutes(r) })
	return s, r
}

func redeemAt(t *testing.T, r http.Handler, token string, body map[string]interface{}) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost,
		"/api/signer/invites/"+token+"/redeem", bytes.NewReader(b)))
	return rec
}

// nothingWasSealed fails the test if a refused redeem left an owner behind.
func nothingWasSealed(t *testing.T, s *CoreServer) {
	t.Helper()
	if sealed, err := s.sealedOwnerAuthority(); err == nil && sealed != nil {
		t.Fatalf("a refused redeem sealed an owner: %+v", sealed)
	}
}

// THE FAULT. A third party who has the invite link and reads the anchored
// owner's identifier redeems first, naming that identifier with a key of their
// own. Accepted, that key is sealed as the owner's, and ownerAuthority answers
// with it: the real owner's own log never reaches the stranger's key, so the
// seal outranks it for good.
func TestAStrangerWithTheInviteCannotRedeemAsTheAnchoredOwner(t *testing.T) {
	owner := aPairwiseIdentityFrom(t, 11)
	stranger := aPairwiseIdentityFrom(t, 12)
	s, r := anOrganisationAnchoring(t, owner.aid, "tok-a")

	// Exactly what a stranger can send today: the anchored identifier, their
	// own key, and a vouch that is only required to be present.
	rec := redeemAt(t, r, "tok-a", map[string]interface{}{
		"pairwise_aid":    owner.aid,
		"public_key":      stranger.key,
		"next_public_key": "DNEXT",
		"vouch_sig":       "anything",
	})
	if rec.Code != http.StatusForbidden {
		oa, _ := s.ownerAuthority()
		t.Fatalf("a stranger holding the invite was accepted as %s, and the organisation now "+
			"answers to their key (%+v)", owner.aid, oa)
	}
	nothingWasSealed(t, s)

	// And with a proof made by the stranger's own identity: it proves they hold
	// an identity, not the one they named.
	body := redeemBody(t, "tok-a", stranger, stranger.seed)
	body["pairwise_aid"] = owner.aid
	if rec := redeemAt(t, r, "tok-a", body); rec.Code != http.StatusForbidden {
		t.Fatal("a proof for one identity was accepted as control of another")
	}
	nothingWasSealed(t, s)

	// The invite was handed back each time, so the real owner can still found.
	if rec := redeemAt(t, r, "tok-a", redeemBody(t, "tok-a", owner, owner.seed)); rec.Code != http.StatusOK {
		t.Fatalf("the real owner was refused after the stranger's attempts: %d %s", rec.Code, rec.Body)
	}
}

// The honest case, end to end. Without it every refusal here would be met by a
// route that refuses everybody.
func TestTheOwnerWhoHoldsTheAnchoredIdentityRedeems(t *testing.T) {
	owner := aPairwiseIdentityFrom(t, 21)
	s, r := anOrganisationAnchoring(t, owner.aid, "tok-a")

	rec := redeemAt(t, r, "tok-a", redeemBody(t, "tok-a", owner, owner.seed))
	if rec.Code != http.StatusOK {
		t.Fatalf("an honest redeem was refused: %d %s", rec.Code, rec.Body)
	}
	oa, err := s.ownerAuthority()
	if err != nil || oa.AID != owner.aid || oa.PublicKey != owner.key {
		t.Fatalf("the organisation does not answer to the owner who redeemed: %+v (%v)", oa, err)
	}
}

// A proof made for one invite is not accepted for another: the token is in what
// is signed.
func TestAProofMadeForAnotherInviteIsRefused(t *testing.T) {
	owner := aPairwiseIdentityFrom(t, 31)
	s, r := anOrganisationAnchoring(t, owner.aid, "tok-a", "tok-b")

	captured := redeemBody(t, "tok-b", owner, owner.seed)
	if rec := redeemAt(t, r, "tok-a", captured); rec.Code != http.StatusForbidden {
		t.Fatal("a proof signed for one invite redeemed another")
	}
	nothingWasSealed(t, s)
}

// A log that verifies is not enough: the signature has to be made by the key
// that log puts in force, and the key offered has to be that key.
func TestALogThatVerifiesButWhoseKeyDidNotSignIsRefused(t *testing.T) {
	owner := aPairwiseIdentityFrom(t, 41)
	stranger := aPairwiseIdentityFrom(t, 42)

	t.Run("signed by another key", func(t *testing.T) {
		s, r := anOrganisationAnchoring(t, owner.aid, "tok-a")
		// The owner's real log, the owner's key, and the stranger's signature.
		if rec := redeemAt(t, r, "tok-a", redeemBody(t, "tok-a", owner, stranger.seed)); rec.Code != http.StatusForbidden {
			t.Fatal("a signature by a key the log does not put in force was accepted")
		}
		nothingWasSealed(t, s)
	})

	t.Run("another key offered", func(t *testing.T) {
		s, r := anOrganisationAnchoring(t, owner.aid, "tok-a")
		// The owner's real log, offered with the stranger's key and signed by it.
		id := owner
		id.key = stranger.key
		if rec := redeemAt(t, r, "tok-a", redeemBody(t, "tok-a", id, stranger.seed)); rec.Code != http.StatusForbidden {
			t.Fatal("a key the owner's log does not put in force was offered and accepted")
		}
		nothingWasSealed(t, s)
	})

	t.Run("no proof at all", func(t *testing.T) {
		s, r := anOrganisationAnchoring(t, owner.aid, "tok-a")
		body := redeemBody(t, "tok-a", owner, owner.seed)
		delete(body, "owner_signature")
		rec := redeemAt(t, r, "tok-a", body)
		if rec.Code != http.StatusForbidden {
			t.Fatal("a redeem with no signature was accepted")
		}
		if !strings.Contains(rec.Body.String(), "signature") {
			t.Fatalf("the refusal does not say what is missing: %s", rec.Body)
		}
		nothingWasSealed(t, s)
	})
}

// What the owner signs covers every field that decides what is recorded, so
// none of them can be changed on the way while the signature still verifies.
func TestEveryFieldTheRedeemRecordsIsSigned(t *testing.T) {
	base := SignerAcceptance{
		InviteToken: "t", PairwiseAID: "E1", PublicKey: "D1", NextPublicKey: "D2",
		CeremonyExtras: CeremonyExtras{
			NextPostQuantumDigest: "q1", AfterNextPublicKey: "D3", AfterNextPostQuantumDigest: "q2",
		},
		BackupSealPublicKeyB64: "b", OOBI: "o", MachineOwnerAID: "m",
	}
	changes := map[string]func(*SignerAcceptance){
		"invite":                 func(a *SignerAcceptance) { a.InviteToken = "x" },
		"identifier":             func(a *SignerAcceptance) { a.PairwiseAID = "x" },
		"key":                    func(a *SignerAcceptance) { a.PublicKey = "x" },
		"next key":               func(a *SignerAcceptance) { a.NextPublicKey = "x" },
		"next digest":            func(a *SignerAcceptance) { a.NextPostQuantumDigest = "x" },
		"key after next":         func(a *SignerAcceptance) { a.AfterNextPublicKey = "x" },
		"digest after next":      func(a *SignerAcceptance) { a.AfterNextPostQuantumDigest = "x" },
		"recovery key":           func(a *SignerAcceptance) { a.BackupSealPublicKeyB64 = "x" },
		"address":                func(a *SignerAcceptance) { a.OOBI = "x" },
		"machine claim identity": func(a *SignerAcceptance) { a.MachineOwnerAID = "x" },
	}
	want := string(SignerRedeemSigningInput(base))
	for what, change := range changes {
		a := base
		change(&a)
		if string(SignerRedeemSigningInput(a)) == want {
			t.Errorf("the %s is not in what the owner signs", what)
		}
	}
	// And it can never be mistaken for what a machine's claimant signs.
	if want == string(claimSigningInput("t", "t", "E1", "D1")) {
		t.Error("a redeem's signed text equals a pairing claim's")
	}
}

// What an owner's device actually sends, received by the real route. Fails if
// the device stops sending the proof, signs other bytes than the route checks,
// or presents a log the route cannot verify.
func TestADevicesOwnRedeemIsAcceptedByTheRoute(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1") // the organisation is on this machine in the test
	device := agentWithDerivedIdentity(t)
	if err := device.initLoginHandler(); err != nil {
		t.Skipf("login engine unavailable: %v", err)
	}
	rel, err := device.loginHandler.GetOrCreateRelationship("EORGAID",
		&login.ChallengeBundle{SiteAID: "EORGAID"})
	if err != nil {
		t.Fatal(err)
	}
	org, r := anOrganisationAnchoring(t, rel.PairwiseAID, "tok")
	srv := httptest.NewServer(r)
	defer srv.Close()

	if err := signOrgRedeemFor(t, device, srv.URL); err != nil {
		t.Fatalf("the organisation refused the device's own redeem: %v", err)
	}
	oa, err := org.ownerAuthority()
	if err != nil || oa.AID != rel.PairwiseAID {
		t.Fatalf("the organisation does not answer to the device that redeemed: %+v (%v)", oa, err)
	}
}

// aProvenAcceptance is an acceptance of token by id that proves control of it,
// for a test about a guard that runs after the proof: without one it would be
// refused before reaching the guard, and pass while testing nothing.
func aProvenAcceptance(t *testing.T, token string, id aPairwiseIdentity) SignerAcceptance {
	t.Helper()
	a := SignerAcceptance{InviteToken: token, PairwiseAID: id.aid, PublicKey: id.key, OwnerKEL: id.kel}
	sig, err := login.SignString(string(SignerRedeemSigningInput(a)), id.seed)
	if err != nil {
		t.Fatal(err)
	}
	a.OwnerSignature = sig
	return a
}

// The signed bytes are plain JSON another implementation can rebuild: sorted
// keys, no whitespace, no trailing newline, and an address written as it is.
func TestTheSignedRedeemTextIsPlainSortedJSON(t *testing.T) {
	got := string(SignerRedeemSigningInput(SignerAcceptance{
		InviteToken: "tok", PairwiseAID: "EA", PublicKey: "DK", OOBI: "https://x/oobi?a=1&b=2",
	}))
	want := `{"after_next_post_quantum_digest":"","after_next_public_key":"","backup_seal_public_key_b64":"",` +
		`"invite_token":"tok","machine_owner_aid":"","next_post_quantum_digest":"","next_public_key":"",` +
		`"oobi":"https://x/oobi?a=1&b=2","pairwise_aid":"EA","public_key":"DK","role":"redeem_signer_invite"}`
	if got != want {
		t.Fatalf("the signed text is\n%s\nwant\n%s", got, want)
	}
}
