package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/keyderivation"
	"identity-agent-core/login"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"

	keri "github.com/grapeid/keri-go"
)

// What a person's agent actually sends when they agree to own an organisation.
//
// This is the one request the whole founding hangs on, and it was missing the
// two fields the organisation refuses without. The failure was invisible from
// both ends: the person's agent reported that it had signed, the organisation
// answered 400 to a call nobody watched, and its screen went on waiting for an
// owner who had already agreed. Nothing said the two were talking past each
// other.

// captureRedeem stands in for the organisation, recording the redeem body and
// answering the way the real handler does.
func captureRedeem(t *testing.T, got *map[string]string) *httptest.Server {
	t.Helper()
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1") // the owner is testing against a local site
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/redeem") {
			http.NotFound(w, r)
			return
		}
		// The proof's key log is a list; everything else is a string.
		var all map[string]any
		if err := json.NewDecoder(r.Body).Decode(&all); err != nil {
			t.Errorf("the organisation could not read the redeem: %v", err)
		}
		for k, v := range all {
			if str, ok := v.(string); ok {
				(*got)[k] = str
			} else if v != nil {
				b, _ := json.Marshal(v)
				(*got)[k] = string(b)
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"status": "accepted"})
	}))
}

// The real handler's own rule, asserted here so this test fails if that rule
// ever moves: an organisation refuses an owner it cannot verify.
func TestAnOrganisationStillRefusesAnOwnerItCannotVerify(t *testing.T) {
	s := agentWithDerivedIdentity(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/signer/invites/tok/redeem",
		strings.NewReader(`{"pairwise_aid":"ESIGNER","vouch_sig":"sig"}`))
	s.handleRedeemSignerInvite(w, r)

	if w.Code == http.StatusOK {
		t.Fatal("an organisation accepted an owner whose signature it could not check")
	}
	if !strings.Contains(w.Body.String(), "public_key") {
		t.Fatalf("the refusal does not name what is missing: %s", w.Body)
	}
}

// And the half that was broken: what the signer's agent puts in that request.
func TestSigningForAnOrganisationSendsWhatItRefusesWithout(t *testing.T) {
	body := map[string]string{}
	org := captureRedeem(t, &body)
	defer org.Close()

	// With a KERI engine, as a running device has, so it can mint the identity
	// it would claim a machine with, whose key it hands over.
	s := adoptingOwner(t)
	// The relationship this signs under is derived by the login engine, so the
	// action genuinely needs it — the same dependency the real path has.
	if err := s.initLoginHandler(); err != nil {
		t.Skipf("login engine unavailable: %v", err)
	}
	if err := signOrgRedeemFor(t, s, org.URL); err != nil {
		t.Fatalf("signing for the organisation failed: %v", err)
	}

	// THE POINT. Without these the organisation answers 400 and the founding
	// never completes, however correct everything either side did.
	if body["public_key"] == "" {
		t.Error("no public key was sent, so the organisation cannot verify its own owner " +
			"and refuses the request outright")
	}
	// The owner keys: the key this person owns the organisation with, which
	// is not the identifier's own, and the one it commits to.
	if body["owner_key"] == "" || body["owner_key"] == body["public_key"] {
		t.Errorf("the owner key sent was %q: an owner key is a key of its own, not the identifier's", body["owner_key"])
	}
	if body["owner_next_key"] == "" || body["owner_key_signature"] == "" {
		t.Error("no rotation key was sent, or the owner key did not sign, so this owner could never be replaced — which is " +
			"the one thing founding an organisation as its own root exists to keep possible")
	}
	// An ownership change is one rotation, so nothing after the next pair is
	// asked for or sent.
	if body["owner_after_next_key"] != "" || body["owner_after_next_post_quantum_digest"] != "" {
		t.Errorf("a key after the next was sent (%q): no ownership change uses one", body["owner_after_next_key"])
	}
	// It agreed as the owner identity it hands the recovery key for.
	if body["pairwise_aid"] != body["machine_owner_aid"] {
		t.Errorf("it agreed as %q and handed over the recovery key of %q: ADR-030 Amendment 5 has one owner identity for both",
			body["pairwise_aid"], body["machine_owner_aid"])
	}
	// And the recovery key, which decides whether the organisation can ever be
	// restored after losing the machine it runs on.
	if body["backup_seal_public_key_b64"] == "" {
		t.Error("no recovery key was sent, so this organisation can write no backup anybody " +
			"could restore, and on rented hardware has no way back into its own disk")
	}
	// It is the key of the owner identity minted for this organisation in the
	// same step, never the signer's own.
	if id, minted, err := s.DataStore.MachineOwnerIdentity(body["machine_owner_aid"]); err != nil || !minted {
		t.Errorf("no owner identity was minted to go with the recovery key (%v)", err)
	} else if seed, err := secureenclave.LoadRootSeed(s.DataDir); err != nil {
		t.Fatal(err)
	} else if _, want, err := keyderivation.MachineOwnerSealKey(seed, id.KeyBytes); err != nil ||
		body["backup_seal_public_key_b64"] != backup.EncodeB64(want) {
		t.Errorf("the recovery key sent is not the key of the owner identity sent (%v)", err)
	} else if body["backup_seal_owner_bytes_b64"] != backup.EncodeB64(id.KeyBytes) {
		// The bytes go with the key, so the words alone find it again.
		t.Errorf("the owner bytes sent are %q, not the owner identity's", body["backup_seal_owner_bytes_b64"])
	}

	// The vouch is signed with the same key that was handed over, or the
	// organisation would be verifying one key against another.
	if body["pairwise_aid"] == "" || body["vouch_sig"] == "" {
		t.Error("the vouch itself is incomplete")
	}
	// And the proof that this device holds the identity it names, without
	// which the organisation refuses the redeem.
	if body["owner_signature"] == "" || body["owner_kel"] == "" || body["owner_kel"] == "[]" {
		t.Error("no proof of control was sent, so the organisation refuses the redeem")
	}
}

// signOrgRedeemFor runs the sign_org action the way a scan does: an approved
// decision over an Ask naming an organisation, against the URL that stands in
// for it.
func signOrgRedeemFor(t *testing.T, s *CoreServer, orgURL string) error {
	t.Helper()
	standInForTheOrganisationsLog(t, s)
	ask, _ := json.Marshal(signerPayload{
		OrgName:     "Test Organisation",
		OrgAID:      "EORGAID",
		SiteAID:     "EORGAID",
		InviteToken: "tok",
	}.asItsOrganisationSignsAt(orgURL))
	_, err := addSignerAsk{}.Execute(s, AskContext{
		Base:     orgURL,
		Token:    "tok",
		AskBytes: ask,
		T:        4,
	}, ScanDecision{Approved: true})
	return err
}

// A device that cannot mint the identity it would own the organisation's
// machine with has no recovery key to hand over, so it refuses to sign for
// the organisation and sends nothing: the organisation is not founded without
// a key to restore its backups with, and the invite is not spent.
func TestSigningForAnOrganisationWithNoRecoveryKeySendsNothing(t *testing.T) {
	body := map[string]string{}
	org := captureRedeem(t, &body)
	defer org.Close()

	s := agentWithDerivedIdentity(t) // no KERI engine, so it can mint no identity
	if err := s.initLoginHandler(); err != nil {
		t.Skipf("login engine unavailable: %v", err)
	}
	err := signOrgRedeemFor(t, s, org.URL)
	if err == nil || !strings.Contains(err.Error(), "could hand over no key") {
		t.Fatalf("signed for an organisation with no recovery key to hand it: %v", err)
	}
	if len(body) != 0 {
		t.Fatalf("a redeem reached the organisation: %v", body)
	}
}

// signOrgRedeemNamedFor is signOrgRedeemFor for an organisation whose log
// names owner, an owner identity of this device, as its owner.
func signOrgRedeemNamedFor(t *testing.T, s *CoreServer, orgURL, owner string) error {
	t.Helper()
	ask, _ := json.Marshal(signerPayload{OrgName: "Test Organisation", OrgAID: "EORG", SiteAID: "EORG", InviteToken: "tok"}.asItsOrganisationSignsAt(orgURL))
	standInForTheOrganisationsLog(t, s)
	ev := aFoundingNaming(t, owner)
	itAgreedToOwn(t, s, owner, "EORG")
	s.organisationsLog = aLogOf(ev)
	_, err := addSignerAsk{}.Execute(s, AskContext{Base: orgURL, Token: "tok", AskBytes: ask, T: 4}, ScanDecision{Approved: true})
	return err
}

// standInForTheOrganisationsLog makes s take the organisation a test names as
// verified, and read its key log as a founding that names no owner key of
// this device, for a test whose organisation serves no log.
func standInForTheOrganisationsLog(t *testing.T, s *CoreServer) {
	t.Helper()
	pub := ed25519.NewKeyFromSeed(seedOf(150)).Public().(ed25519.PublicKey)
	next := ed25519.NewKeyFromSeed(seedOf(151)).Public().(ed25519.PublicKey)
	icp, err := iacrypto.BuildEd25519InceptionOfAnEarlierScheme(pub, next)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(icp.RawBytesB64)
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	s.verifyParty = func(aid, _, _ string) (login.VerifiedParty, error) { return login.PartyForATest(aid), nil }
	s.organisationsLog = aLogOf(ev)
}

// aLogOf is the reading of an organisation's log that holds events.
func aLogOf(events ...*keri.Event) func(aid, oobi string) ([]map[string]interface{}, error) {
	var records []map[string]interface{}
	for _, ev := range events {
		records = append(records, map[string]interface{}{"raw_bytes_b64": base64.StdEncoding.EncodeToString(ev.Raw)})
	}
	return func(string, string) ([]map[string]interface{}, error) { return records, nil }
}

// itAgreedToOwn records on device that owner, an owner identity of its own,
// anchors organisation, as founding it does.
func itAgreedToOwn(t *testing.T, device *CoreServer, owner, organisation string) {
	t.Helper()
	res, err := device.DataStore.(*store.SQLiteStore).DB().Exec(
		`UPDATE machine_owner_identities SET anchored_m = ? WHERE aid = ?`, organisation, owner)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("this device holds no owner identity %s", owner)
	}
}
