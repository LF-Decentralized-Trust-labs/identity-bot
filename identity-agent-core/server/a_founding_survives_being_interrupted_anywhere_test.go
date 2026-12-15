package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"identity-agent-core/endpoint"
	"identity-agent-core/login"
	"identity-agent-core/ownership"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
	"identity-agent-core/witness"

	"github.com/go-chi/chi/v5"
)

// A founding stopped at any point named in ADR-087 decision 7 and its
// Amendment 1 ends as the record requires: a lost answer is asked about and
// the commit sent again, a retry changes nothing, the owner identity is given
// up only on an "expired" the machine signed or when the person abandons, and
// a restart of either side resumes from what it kept.

// interruptions stands between the owner's device and the machine: it can
// lose the answer to one request after the machine has acted on it, make the
// machine unreachable, or answer a path itself as somebody in between would.
type interruptions struct {
	mu          sync.Mutex
	loseAnswer  map[string]int
	unreachable bool
	answer      map[string]func(*http.Request) *http.Response
}

func (i *interruptions) RoundTrip(r *http.Request) (*http.Response, error) {
	i.mu.Lock()
	unreachable := i.unreachable
	var answer func(*http.Request) *http.Response
	for prefix, a := range i.answer {
		if strings.HasPrefix(r.URL.Path, prefix) {
			answer = a
		}
	}
	lose := i.loseAnswer[r.URL.Path] > 0
	if lose {
		i.loseAnswer[r.URL.Path]--
	}
	i.mu.Unlock()
	if answer != nil {
		return answer(r), nil
	}
	if unreachable {
		return nil, errors.New("the machine cannot be reached")
	}
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err == nil && lose {
		resp.Body.Close()
		return nil, errors.New("the answer was lost on the way back")
	}
	return resp, err
}

func (i *interruptions) set(f func(i *interruptions)) {
	i.mu.Lock()
	defer i.mu.Unlock()
	f(i)
}

// interrupted puts interruptions between every owner's device and machine in
// the test.
func interrupted(t *testing.T) *interruptions {
	t.Helper()
	i := &interruptions{loseAnswer: map[string]int{}, answer: map[string]func(*http.Request) *http.Response{}}
	prior := foundingClient
	foundingClient = func() *http.Client { return &http.Client{Transport: i} }
	t.Cleanup(func() { foundingClient = prior })
	return i
}

// restartTheDevice stands in for the owner's device stopping and starting
// again: a new core on the same data directory, with nothing held in memory.
func restartTheDevice(t *testing.T, d *CoreServer) *CoreServer {
	t.Helper()
	ds, err := store.NewSQLiteStore(d.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ds.Close() })
	s := &CoreServer{localOwnerSecret: testOwnerSecret, DataDir: d.DataDir, DataStore: ds, EventHub: NewEventHub()}
	endsItsBackgroundWork(t, s)
	eng := startedEngine(t)
	s.KeriDriver = eng
	s.engineSigns()
	s.EndpointService = endpoint.New(nil, 0)
	s.WitnessService = witness.NewService(witness.NewSQLiteStore(ds.DB()), ds, eng, "desktop")
	acceptsThatBox(s)
	s.reloadKeyLogs()
	return s
}

// aFoundingToInterrupt is a machine showing a code and an owner's device.
func aFoundingToInterrupt(t *testing.T) (*foundingMachine, *CoreServer, string, *interruptions) {
	t.Helper()
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	return m, adoptingOwner(t), code, interrupted(t)
}

func stateIs(t *testing.T, a store.FoundingAttempt, want string) {
	t.Helper()
	if a.State != want {
		t.Fatalf("the attempt is %s (%s), and should be %s", a.State, a.Error, want)
	}
}

// founded checks the attempt founded the machine, and both sides agree.
func founded(t *testing.T, m *foundingMachine, owner *CoreServer, a store.FoundingAttempt) {
	t.Helper()
	stateIs(t, a, store.AttemptFounded)
	id, _ := m.DataStore.GetIdentity()
	if id == nil || id.AID != a.MachineAID {
		t.Fatalf("the machine founded %v, and the device checked %s", id, a.MachineAID)
	}
	if x, _, _ := owner.DataStore.MachineOwnerIdentity(a.OwnerAID); x.AnchoredM != a.MachineAID || x.GivenUpFor != "" {
		t.Fatalf("the owner identity anchors %q and was given up for %q", x.AnchoredM, x.GivenUpFor)
	}
}

func TestAFoundingStoppedBeforePrepareResumes(t *testing.T) {
	m, owner, code, i := aFoundingToInterrupt(t)
	i.set(func(i *interruptions) { i.loseAnswer["/api/provisioning/expect"] = 1 })
	_, a := adopt(t, owner, m.srv.URL, code, "")
	stateIs(t, a, store.AttemptOffered)
	_, a = resume(t, owner, a.ID)
	founded(t, m, owner, a)
}

func TestAPrepareWhoseAnswerWasLostIsSentAgainAndGetsTheSameEvent(t *testing.T) {
	m, owner, code, i := aFoundingToInterrupt(t)
	i.set(func(i *interruptions) { i.loseAnswer["/api/pairing/prepare"] = 1 })
	_, a := adopt(t, owner, m.srv.URL, code, "")
	stateIs(t, a, store.AttemptPrepareSent)
	ex, _ := m.DataStore.LiveFoundingExchange()
	_, a = resume(t, owner, a.ID)
	founded(t, m, owner, a)
	if a.MachineAID != ex.MachineAID {
		t.Fatal("the prepare sent again was given a different event")
	}
}

// A founding the device's check refuses anchors nothing: here the person did
// not accept a machine that can never be confirmed, and the machine names no
// witnesses. The refusal names the check that failed.
func TestAFoundingThatFailsTheCheckAnchorsNothing(t *testing.T) {
	// The machine has no witnesses to offer, so it names none. The owner's
	// device has one: an owner identity is made only with a witness.
	m, owner, code, _ := aFoundingToInterrupt(t)
	m.WitnessService = nil
	rec, a := adoptWith(t, owner, map[string]interface{}{"box_url": m.srv.URL, "adoption_code": code})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a founding the check refuses was answered %d", rec.Code)
	}
	stateIs(t, a, store.AttemptRefused)
	if a.Reason != reasonCheckFailed+ownership.ErrWitnessNotAccepted.Code() {
		t.Fatalf("the refusal says %q, not which check failed", a.Reason)
	}
	if x, _, _ := owner.DataStore.MachineOwnerIdentity(a.OwnerAID); x.AnchoredM != "" {
		t.Fatal("the owner identity anchored a founding its device refused")
	}
	if id, _ := m.DataStore.GetIdentity(); id != nil {
		t.Fatal("the machine founded with no anchor")
	}
}

// The device stops after the check, after reserving the anchor's place, and
// after signing it, each before the anchor is kept; resumed, it writes the
// same anchor once and the founding completes.
func TestAFoundingStoppedAroundTheAnchorResumes(t *testing.T) {
	for _, step := range []ownerLogStep{ownerLogBeforeReserving, ownerLogReserved, ownerLogSigned} {
		t.Run(string(step), func(t *testing.T) {
			m, owner, code, _ := aFoundingToInterrupt(t)
			owner.ownerLog.stopAt = func(at ownerLogStep) error {
				if at == step {
					return errors.New("the device stopped")
				}
				return nil
			}
			_, a := adopt(t, owner, m.srv.URL, code, "")
			stateIs(t, a, store.AttemptChecked)
			owner.ownerLog.stopAt = nil
			_, a = resume(t, owner, a.ID)
			founded(t, m, owner, a)
			kel := owner.kelToPresent(a.OwnerAID)
			if len(kel) != 2 {
				t.Fatalf("the owner identity's log holds %d events; one anchor was to be written", len(kel))
			}
		})
	}
}

// An owner identity and a machine that name no witnesses are anchored and
// never confirmed, and the device records exactly that.
func TestAFoundingWithNoWitnessesIsAnchoredAndNeverConfirmed(t *testing.T) {
	m, owner, code, _ := aFoundingToInterrupt(t)
	_, a := adopt(t, owner, m.srv.URL, code, "")
	founded(t, m, owner, a)
	if a.Standing != string(ownerLogAnchored) {
		t.Fatalf("a founding no witness can confirm is recorded as %q", a.Standing)
	}
}

func TestACommitWhoseAnswerWasLostIsAskedAboutAndSentAgain(t *testing.T) {
	m, owner, code, i := aFoundingToInterrupt(t)
	i.set(func(i *interruptions) {
		i.loseAnswer["/api/pairing/complete"] = 1
	})
	_, a := adopt(t, owner, m.srv.URL, code, "")
	// The machine committed; the device learned so from the signed answer and
	// asks the commit again for its answer, in the same pass or on resume.
	if a.State != store.AttemptFounded {
		stateIs(t, a, store.AttemptCommitSent)
		_, a = resume(t, owner, a.ID)
	}
	founded(t, m, owner, a)
}

// With no answer, or a forged or replayed one, the device keeps asking and
// gives nothing up; on the machine's own signed "expired" it gives the owner
// identity up, and the next founding names a fresh one.
func TestOnlyTheMachinesSignedExpiredGivesTheOwnerIdentityUp(t *testing.T) {
	m, owner, code, i := aFoundingToInterrupt(t)
	i.set(func(i *interruptions) { i.unreachable = true })
	// Reach the commit with the machine unreachable only for it.
	i.set(func(i *interruptions) { i.unreachable = false; i.loseAnswer["/api/pairing/complete"] = 0 })
	owner.ownerLog.stopAt = func(at ownerLogStep) error {
		if at == ownerLogSaved {
			i.set(func(i *interruptions) { i.unreachable = true })
		}
		return nil
	}
	_, a := adopt(t, owner, m.srv.URL, code, "")
	owner.ownerLog.stopAt = nil
	stateIs(t, a, store.AttemptCommitSent)
	if !strings.Contains(a.Error, "cannot be reached") || !strings.Contains(a.Error, a.ExpiresAt) {
		t.Fatalf("the device does not say the machine cannot be reached and when the founding expires: %s", a.Error)
	}

	// A forged "expired", signed by a key that is not the offer's.
	forged := func(r *http.Request) *http.Response {
		text, _ := foundingStatusText(a.ExchangeID, "", "", r.URL.Query().Get("nonce"), store.ExchangeExpired)
		sig, _ := login.SignString(string(text), bytes.Repeat([]byte{9}, 32))
		body := `{"answer":` + string(mustJSON(t, string(text))) + `,"signature":"` + sig + `"}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}
	}
	i.set(func(i *interruptions) { i.answer["/api/pairing/exchanges/"] = forged })
	_, a = resume(t, owner, a.ID)
	stateIs(t, a, store.AttemptCommitSent)

	// A real answer, captured for another nonce, replayed.
	i.set(func(i *interruptions) { i.unreachable = false; delete(i.answer, "/api/pairing/exchanges/") })
	captured, err := m.srv.Client().Get(m.srv.URL + "/api/pairing/exchanges/" + a.ExchangeID + "?nonce=captured")
	if err != nil {
		t.Fatal(err)
	}
	replay, _ := io.ReadAll(captured.Body)
	captured.Body.Close()
	i.set(func(i *interruptions) {
		i.unreachable = true
		i.answer["/api/pairing/exchanges/"] = func(*http.Request) *http.Response {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(replay)), Header: http.Header{}}
		}
	})
	_, a = resume(t, owner, a.ID)
	stateIs(t, a, store.AttemptCommitSent)
	if x, _, _ := owner.DataStore.MachineOwnerIdentity(a.OwnerAID); x.GivenUpFor != "" {
		t.Fatal("a forged or replayed answer gave the owner identity up")
	}

	// The founding expires at the machine, which says so, signed.
	itExpired(t, m, a.ExchangeID)
	i.set(func(i *interruptions) { i.unreachable = false; delete(i.answer, "/api/pairing/exchanges/") })
	rec, a := resume(t, owner, a.ID)
	if rec.Code != http.StatusGone {
		t.Fatalf("an expired founding was answered %d", rec.Code)
	}
	stateIs(t, a, store.AttemptExpired)
	if x, _, _ := owner.DataStore.MachineOwnerIdentity(a.OwnerAID); x.GivenUpFor != a.MachineAID {
		t.Fatal("the owner identity that anchored an expired founding was not given up")
	}
	if id, _ := m.DataStore.GetIdentity(); id != nil {
		t.Fatal("an expired founding was committed")
	}

	// The machine is still told to expect the given-up identity (ADR-034
	// Amendment 2), which still signs that claim; the next founding names a
	// fresh owner identity beside it (ADR-087 decision 7).
	_, next := adopt(t, owner, m.srv.URL, code, a.OwnerAID)
	founded(t, m, owner, next)
	if next.OwnerAID == a.OwnerAID || next.ClaimerAID != a.OwnerAID {
		t.Fatal("a given-up owner identity was used again as owner, or not as the expected claimer")
	}
}

// The person abandons a founding whose commit was never answered: the owner
// identity that anchored is given up, and the machine's prepared founding is
// cancelled with the claimer's signature.
func TestAnAbandonedFoundingGivesItsOwnerIdentityUpAndIsCancelled(t *testing.T) {
	m, owner, code, i := aFoundingToInterrupt(t)
	owner.ownerLog.stopAt = func(at ownerLogStep) error {
		if at == ownerLogSaved {
			i.set(func(i *interruptions) { i.unreachable = true })
		}
		return nil
	}
	_, a := adopt(t, owner, m.srv.URL, code, "")
	owner.ownerLog.stopAt = nil
	stateIs(t, a, store.AttemptCommitSent)
	i.set(func(i *interruptions) { i.unreachable = false })
	_, a = abandon(t, owner, a.ID)
	stateIs(t, a, store.AttemptAbandoned)
	if x, _, _ := owner.DataStore.MachineOwnerIdentity(a.OwnerAID); x.GivenUpFor != a.MachineAID {
		t.Fatal("the abandoned founding's owner identity was not given up")
	}
	if ex, _ := m.DataStore.FoundingExchange(a.ExchangeID); ex.State != store.ExchangeExpired {
		t.Fatalf("the machine's prepared founding was not cancelled: %s", ex.State)
	}
}

// The machine restarts between prepare and commit, and the founding commits.
func TestAMachineRestartedBetweenPrepareAndCommitFounds(t *testing.T) {
	m, owner, code, _ := aFoundingToInterrupt(t)
	owner.ownerLog.stopAt = func(at ownerLogStep) error {
		if at == ownerLogBeforeReserving {
			return errors.New("the device stopped")
		}
		return nil
	}
	_, a := adopt(t, owner, m.srv.URL, code, "")
	stateIs(t, a, store.AttemptChecked)
	owner.ownerLog.stopAt = nil
	m.restart(t)
	_, a = resume(t, owner, a.ID)
	founded(t, m, owner, a)
}

// The device restarts in each state it can stop in, and the founding resumes
// from what it kept.
func TestADeviceRestartedInAnyStateResumes(t *testing.T) {
	for _, c := range []struct {
		state string
		stop  func(i *interruptions, owner *CoreServer)
	}{
		{store.AttemptOffered, func(i *interruptions, _ *CoreServer) { i.loseAnswer["/api/provisioning/expect"] = 1 }},
		{store.AttemptPrepareSent, func(i *interruptions, _ *CoreServer) { i.loseAnswer["/api/pairing/prepare"] = 1 }},
		{store.AttemptChecked, func(_ *interruptions, owner *CoreServer) {
			owner.ownerLog.stopAt = func(at ownerLogStep) error {
				if at == ownerLogReserved {
					return errors.New("the device stopped")
				}
				return nil
			}
		}},
		{store.AttemptCommitSent, func(i *interruptions, owner *CoreServer) {
			owner.ownerLog.stopAt = func(at ownerLogStep) error {
				if at == ownerLogSaved {
					i.set(func(i *interruptions) { i.unreachable = true })
				}
				return nil
			}
		}},
	} {
		t.Run(c.state, func(t *testing.T) {
			m, owner, code, i := aFoundingToInterrupt(t)
			i.mu.Lock()
			c.stop(i, owner)
			i.mu.Unlock()
			_, a := adopt(t, owner, m.srv.URL, code, "")
			stateIs(t, a, c.state)
			i.set(func(i *interruptions) { i.unreachable = false })
			again := restartTheDevice(t, owner)
			_, a = resume(t, again, a.ID)
			founded(t, m, again, a)
		})
	}
}

// The machine stops partway through its commit, after the founding is kept
// and before the rest of the commit is finished. At its next start it
// finishes the commit, and the device's resumed founding completes.
func TestAMachineStoppedPartwayThroughItsCommitFinishesIt(t *testing.T) {
	m, owner, code, i := aFoundingToInterrupt(t)
	owner.ownerLog.stopAt = func(at ownerLogStep) error {
		if at == ownerLogSaved {
			i.set(func(i *interruptions) { i.unreachable = true })
		}
		return nil
	}
	_, a := adopt(t, owner, m.srv.URL, code, "")
	owner.ownerLog.stopAt = nil
	stateIs(t, a, store.AttemptCommitSent)

	// The machine keeps the founding, and stops before finishing.
	ex, _ := m.DataStore.FoundingExchange(a.ExchangeID)
	foundingMu.Lock()
	_, ownerKEL, err := m.checkTheCommitAnchors(ex, owner.kelToPresent(a.OwnerAID))
	if err == nil {
		err = m.commitThePreparedBytes(ex, ownerKEL)
	}
	foundingMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if ex, _ := m.DataStore.FoundingExchange(a.ExchangeID); ex.State != store.ExchangeCommitting {
		t.Fatalf("the exchange is %s", ex.State)
	}
	if _, err := m.sealedOwnerAuthority(); !errors.Is(err, errNoOwnerSealed) {
		t.Fatal("the test stopped the machine after it finished, so it proves nothing")
	}
	m.restart(t)
	if ex, _ := m.DataStore.FoundingExchange(a.ExchangeID); ex.State != store.ExchangeCommitted {
		t.Fatalf("the restarted machine did not finish its commit: %s", ex.State)
	}
	if sealed, err := m.sealedOwnerAuthority(); err != nil || sealed.AID != a.OwnerAID {
		t.Fatal("the restarted machine did not seal its owner")
	}
	i.set(func(i *interruptions) { i.unreachable = false })
	_, a = resume(t, owner, a.ID)
	founded(t, m, owner, a)
}

// The two-way check, ADR-038 decision 3: a third party who
// holds the claim token and names somebody else's identity as owner is
// refused, and one who replays a captured prepare or commit gains nothing.
func TestAThirdPartyWithTheClaimTokenGainsNothing(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	victim := adoptingOwner(t)
	attacker := adoptingOwner(t)

	// The honest claim is made and the machine told whom to expect.
	c := claimFor(t, victim, m, code, true)

	// The attacker holds the token and names the victim's owner identity as
	// founding owner, signing for it with a key of its own.
	forged := c.req
	forged.FoundedOwner = &foundedOwner{AID: c.attempt.OwnerAID, PublicKey: c.req.FoundedOwner.PublicKey,
		KEL: c.req.FoundedOwner.KEL}
	text, _ := prepareFoundingText(forged, c.offer, foundedOwnerRole)
	mine, _, _ := attacker.mintAMachineOwnerIdentity("attacker", machineKindIndividual)
	forged.FoundedOwner.Signature, _ = attacker.signAsOwnerIdentity(mine, text)
	if status, _, body := (aClaim{req: forged, offer: c.offer}).prepare(t, m); status != http.StatusForbidden {
		t.Fatalf("a founding owner the claimer cannot sign for was accepted: %d %s", status, body)
	}
	// It names somebody else as claimer, and signs as itself.
	asSomebody := c.req
	asSomebody.OwnerPublicKey, asSomebody.OwnerKEL = attacker.ownerIdentityProofOrFail(t, mine)
	text, _ = prepareFoundingText(asSomebody, c.offer, prepareFoundingRole)
	asSomebody.OwnerSignature, _ = attacker.signAsOwnerIdentity(mine, text)
	if status, _, body := (aClaim{req: asSomebody, offer: c.offer}).prepare(t, m); status != http.StatusForbidden {
		t.Fatalf("a claim signed by another identity's key was accepted: %d %s", status, body)
	}

	// The honest prepare, captured and replayed by the attacker, gets the same
	// event naming the victim's owner identity, and nothing else.
	_, got, _ := c.prepare(t, m)
	_, replayed, _ := c.prepare(t, m)
	if replayed != got {
		t.Fatal("a replayed prepare was given something new")
	}
	// The commit, captured and replayed, founds only what the victim's owner
	// identity anchored, and after that answers with it.
	if status, body := anchorAndCommit(t, victim, m, c, got); status != http.StatusOK {
		t.Fatalf("the honest commit was refused: %d %s", status, body)
	}
	commit := mustJSON(t, commitFoundingRequest{ExchangeID: c.offer.ExchangeID, OwnerKEL: victim.kelToPresent(c.attempt.OwnerAID)})
	if status, body := post(t, m, "/api/pairing/complete", commit); status != http.StatusOK || !strings.Contains(string(body), got.Identifier) {
		t.Fatalf("a replayed commit was not answered with the founded identity: %d %s", status, body)
	}
	if sealed, _ := m.sealedOwnerAuthority(); sealed == nil || sealed.AID != c.attempt.OwnerAID {
		t.Fatal("the machine answers to somebody other than the owner identity that anchored it")
	}
}

func (s *CoreServer) ownerIdentityProofOrFail(t *testing.T, aid string) (string, []map[string]interface{}) {
	t.Helper()
	key, kel, err := s.ownerIdentityProof(aid)
	if err != nil {
		t.Fatal(err)
	}
	return key, kel
}

// The person abandons a founding whose prepare was answered but not heard:
// nothing was anchored, so no owner identity is given up, and the machine's
// prepared founding is cancelled rather than left for a day.
func TestAnAbandonedFoundingBeforeTheCheckIsCancelledAtTheMachine(t *testing.T) {
	m, owner, code, i := aFoundingToInterrupt(t)
	i.set(func(i *interruptions) { i.loseAnswer["/api/pairing/prepare"] = 1 })
	_, a := adopt(t, owner, m.srv.URL, code, "")
	stateIs(t, a, store.AttemptPrepareSent)
	_, a = abandon(t, owner, a.ID)
	stateIs(t, a, store.AttemptAbandoned)
	if a.Reason != reasonAbandoned {
		t.Fatalf("an abandoned attempt says %q", a.Reason)
	}
	if ex, _ := m.DataStore.FoundingExchange(a.ExchangeID); ex.State != store.ExchangeExpired {
		t.Fatalf("the machine still holds the prepared founding: %s", ex.State)
	}
	if x, _, _ := owner.DataStore.MachineOwnerIdentity(a.OwnerAID); x.GivenUpFor != "" {
		t.Fatal("an owner identity that anchored nothing was given up")
	}
}

// The service that says whether a machine's proof is genuine does not answer:
// the attempt waits, says why, and resumes with the same owner identity.
func TestAnUnreachableAttestationServiceIsWaitedFor(t *testing.T) {
	m, owner, code, _ := aFoundingToInterrupt(t)
	owner.snpChainVerifier = func([]byte) error { return fmt.Errorf("%w: no answer", secureenclave.ErrChainUnavailable) }
	rec, a := adopt(t, owner, m.srv.URL, code, "")
	if rec.Code != http.StatusAccepted || a.Reason != reasonWaitingForAttestation {
		t.Fatalf("an unreachable attestation service gave %d %s %q", rec.Code, a.State, a.Reason)
	}
	before, _ := owner.DataStore.MachineOwnerIdentities()
	owner.snpChainVerifier = func([]byte) error { return nil }
	_, a = resume(t, owner, a.ID)
	founded(t, m, owner, a)
	if after, _ := owner.DataStore.MachineOwnerIdentities(); len(after) != len(before) {
		t.Fatal("resuming minted another owner identity")
	}
}

// A machine founded again, which kept the identifier it published for
// discovery, is recorded as the new founding beside the old, never folded
// into it.
func TestAMachineFoundedAgainIsRecordedAsTheNewFounding(t *testing.T) {
	m, owner, code, _ := aFoundingToInterrupt(t)
	pairingOnce.Lock()
	pairingOnce.offer = &pairingOffer{AID: "EKeptPairingIdentifierOfTheMachine000000000"}
	pairingOnce.Unlock()
	_, first := adopt(t, owner, m.srv.URL, code, "")
	founded(t, m, owner, first)

	again := aFoundingMachine(t)
	pairingOnce.Lock()
	pairingOnce.offer = &pairingOffer{AID: "EKeptPairingIdentifierOfTheMachine000000000"}
	pairingOnce.Unlock()
	_, second := adopt(t, owner, again.srv.URL, again.offeredFromItsScreen(t), "")
	founded(t, again, owner, second)
	agents, _ := owner.DataStore.ListAdoptedAgents()
	byM := map[string]store.AdoptedAgent{}
	for _, a := range agents {
		byM[a.SignsAsAID] = a
	}
	if byM[first.MachineAID].OwnerAID != first.OwnerAID || byM[second.MachineAID].OwnerAID != second.OwnerAID {
		t.Fatalf("the two foundings were not kept apart: %+v", agents)
	}
	if err := owner.DataStore.SaveAdoptedAgent(store.AdoptedAgent{AID: first.MachineAID, SignsAsAID: second.MachineAID,
		OwnerAID: second.OwnerAID, Standing: "anchored"}); !errors.Is(err, store.ErrAnotherFounding) {
		t.Fatalf("a record was overwritten by another founding: %v", err)
	}
}

// aBootstrapWitness is a witness that admits a first-seen inception from
// anybody, as the bootstrap witness a founded identity designates does in
// production (it does so for a person's own identity too). The in-repo peer
// witness, which this wraps, witnesses only an identity it agreed to; here
// the agreement is made the moment an identity it holds nothing of sends its
// first event, which is what admitting a first-seen inception amounts to.
func aBootstrapWitness(t *testing.T) *ownerLogWitness {
	t.Helper()
	w := &ownerLogWitness{peer: startPeer(t, "witness")}
	// It keeps the address records it is sent, as a witness does.
	w.peer.core.DataStore = w.peer.store
	// It answers anybody without a limit. Its limit, on reads and on the
	// events, covers and address records sent to it, is per caller, and in a
	// test every party (each owner's device, each organisation's machine)
	// asks it from this computer's one address, so the limit would be one
	// budget the whole test shares, which no real caller has. A test that
	// founds several organisations comes within a few requests of it, and on
	// a slow computer, where an owner's device asks again while the witness
	// catches up, runs past it and is refused as if the witness could not be
	// asked. The limit itself is proved by its own tests. A witness whose
	// limiter is never made has none (ipRateLimiter.allow); the Once makes
	// nothing else (witnessReadLimiter).
	w.peer.core.witnessLimiterOnce.Do(func() {})
	r := chi.NewRouter()
	w.peer.core.mountWitnessRoutes(r)
	r.Get("/health", func(rw http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(rw).Encode(map[string]any{"service_aid": w.peer.witnessKey})
	})
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if w.down.Load() {
			http.Error(rw, "down", http.StatusServiceUnavailable)
			return
		}
		if req.Method == http.MethodPost && req.URL.Path == "/witness/event" {
			body, _ := io.ReadAll(req.Body)
			var ev struct {
				AID string `json:"aid"`
			}
			if json.Unmarshal(body, &ev) == nil && ev.AID != "" && len(w.holds(t, ev.AID)) == 0 {
				w.peer.willWitnessFor(t, ev.AID)
			}
			req.Body = io.NopCloser(bytes.NewReader(body))
		}
		r.ServeHTTP(rw, req)
	}))
	t.Cleanup(srv.Close)
	pool := []witness.BootstrapWitness{{AID: w.peer.witnessKey, WitnessKey: w.peer.witnessKey, URL: srv.URL,
		Operator: "tests", Default: true}}
	prior := witness.BootstrapWitnesses
	witness.BootstrapWitnesses = func() []witness.BootstrapWitness { return pool }
	t.Cleanup(func() { witness.BootstrapWitnesses = prior })
	return w
}

// The tests' bootstrap witness answers every read a test makes of it, however
// many, so a test that founds several organisations and asks their owners'
// devices to sign is never refused by a limit that stands for no real caller.
func TestTheTestsBootstrapWitnessAnswersEveryReadOfOneTest(t *testing.T) {
	aBootstrapWitness(t)
	base := strings.TrimRight(witness.BootstrapPool()[0].URL, "/")
	for i := 0; i < 300; i++ {
		resp, err := http.Get(base + "/witness/ksn/EAnIdentityNobodyHolds")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("read %d of one test was refused by the witness's rate limit", i+1)
		}
	}
}

// A machine that commits its founding while its witness cannot be reached
// sends its inception again until the witness holds it, after a restart too
// (ADR-087 decision 12).
func TestAFoundingCommittedInAWitnessOutageReachesItsWitnessesLater(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restarted %v", restart), func(t *testing.T) {
			aMachineThatMayFound(t)
			wit := aBootstrapWitness(t)
			m := aFoundingMachine(t)
			code := m.offeredFromItsScreen(t)
			owner := adoptingOwner(t)
			// The owner's device anchors with the witness up; the machine
			// commits with it down.
			owner.ownerLog.stopAt = func(at ownerLogStep) error {
				if at == ownerLogSaved {
					wit.down.Store(true)
				}
				return nil
			}
			_, a := adoptWith(t, owner, map[string]interface{}{"box_url": m.srv.URL, "adoption_code": code})
			owner.ownerLog.stopAt = nil
			if id, _ := m.DataStore.GetIdentity(); id == nil || id.AID != a.MachineAID {
				t.Fatalf("the machine did not commit during the outage: %s %s", a.State, a.Error)
			}
			if len(wit.holds(t, a.MachineAID)) != 0 {
				t.Fatal("the witness held the inception during its outage, so the test proves nothing")
			}
			if restart {
				m.restart(t)
			}
			wit.down.Store(false)
			afterAPass(t, "the inception reached the witness after its outage", func() bool {
				m.witnessOwnLog()
				return len(wit.holds(t, a.MachineAID)) > 0
			})
		})
	}
}

// The device restarts with nothing sent but the request for the offer, with
// the anchor written and the commit not yet sent, and after the commit before
// the address proved it holds the key; each resumes from what it kept.
func TestADeviceRestartedBeforeTheOfferAfterTheAnchorOrBeforeTheProofResumes(t *testing.T) {
	t.Run("started", func(t *testing.T) {
		m, owner, code, i := aFoundingToInterrupt(t)
		i.set(func(i *interruptions) { i.loseAnswer["/api/pairing/begin"] = 1 })
		_, a := adopt(t, owner, m.srv.URL, code, "")
		stateIs(t, a, store.AttemptStarted)
		again := restartTheDevice(t, owner)
		_, a = resume(t, again, a.ID)
		founded(t, m, again, a)
	})
	t.Run("anchored", func(t *testing.T) {
		m, owner, code, _ := aFoundingToInterrupt(t)
		owner.ownerLog.stopAt = func(at ownerLogStep) error {
			if at == ownerLogBeforeReserving {
				return errors.New("the device stopped")
			}
			return nil
		}
		_, a := adopt(t, owner, m.srv.URL, code, "")
		stateIs(t, a, store.AttemptChecked)
		owner.ownerLog.stopAt = nil
		// The anchor is written and kept, and the device stops before it
		// sends the commit.
		ev, err := owner.anchorInOwnerLog(a.OwnerAID, a.MachineAID, 0, a.MachineAID)
		if err != nil {
			t.Fatal(err)
		}
		kept, _ := owner.DataStore.FoundingAttempt(a.ID)
		kept.AnchorSAID, kept.State = ev.SAID, store.AttemptAnchored
		if err := owner.DataStore.SaveFoundingAttempt(*kept); err != nil {
			t.Fatal(err)
		}
		again := restartTheDevice(t, owner)
		_, a = resume(t, again, a.ID)
		founded(t, m, again, a)
	})
	t.Run("committed", func(t *testing.T) {
		m, owner, code, i := aFoundingToInterrupt(t)
		i.set(func(i *interruptions) {
			i.answer["/api/identity/proof"] = func(*http.Request) *http.Response {
				return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("down")), Header: http.Header{}}
			}
		})
		_, a := adopt(t, owner, m.srv.URL, code, "")
		stateIs(t, a, store.AttemptCommitted)
		if a.Reason != reasonWaitingForProof {
			t.Fatalf("a founding waiting for the address's proof says %q", a.Reason)
		}
		i.set(func(i *interruptions) { delete(i.answer, "/api/identity/proof") })
		again := restartTheDevice(t, owner)
		_, a = resume(t, again, a.ID)
		founded(t, m, again, a)
	})
}

// Abandoning asks the machine what it did before anything is given up.
func TestAnAbandonLearnsWhatTheMachineDidFirst(t *testing.T) {
	// The commit was applied and its answer lost; the machine is then out
	// of reach for the commit sent again, and the person abandons.
	committedUnheard := func(t *testing.T) (*foundingMachine, *CoreServer, *interruptions, store.FoundingAttempt) {
		m, owner, code, i := aFoundingToInterrupt(t)
		i.set(func(i *interruptions) {
			i.loseAnswer["/api/pairing/complete"] = 1
			i.answer["/api/pairing/exchanges/"] = func(*http.Request) *http.Response {
				return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("down")), Header: http.Header{}}
			}
		})
		_, a := adopt(t, owner, m.srv.URL, code, "")
		stateIs(t, a, store.AttemptCommitSent)
		return m, owner, i, a
	}

	t.Run("the machine had committed", func(t *testing.T) {
		m, owner, i, a := committedUnheard(t)
		i.set(func(i *interruptions) { delete(i.answer, "/api/pairing/exchanges/") })
		rec, a := abandon(t, owner, a.ID)
		if rec.Code != http.StatusConflict || a.Reason != reasonFoundedBeforeAbandon {
			t.Fatalf("abandoning a founding the machine had committed answered %d %q", rec.Code, a.Reason)
		}
		founded(t, m, owner, a)
	})

	t.Run("the machine says it committed and never proves it holds the key", func(t *testing.T) {
		m, owner, i, a := committedUnheard(t)
		i.set(func(i *interruptions) {
			delete(i.answer, "/api/pairing/exchanges/")
			i.answer["/api/identity/proof"] = func(*http.Request) *http.Response {
				return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("no")), Header: http.Header{}}
			}
		})
		_, a = abandon(t, owner, a.ID)
		stateIs(t, a, store.AttemptAbandoned)
		if a.Reason != reasonAbandonedOutcomeUnknown {
			t.Fatalf("the abandon says %q", a.Reason)
		}
		if x, _, _ := owner.DataStore.MachineOwnerIdentity(a.OwnerAID); x.GivenUpFor != a.MachineAID {
			t.Fatal("the owner identity was not given up")
		}
		if rec, _ := abandon(t, owner, a.ID); rec.Code != http.StatusConflict {
			t.Fatalf("an abandoned attempt was abandoned again: %d", rec.Code)
		}
		i.set(func(i *interruptions) { delete(i.answer, "/api/identity/proof") })
		_, a = resume(t, owner, a.ID)
		founded2 := a.State == store.AttemptFounded
		if !founded2 {
			t.Fatalf("the founding did not complete once the proof arrived: %s %s", a.State, a.Error)
		}
		_ = m
	})

	t.Run("the machine says it ended", func(t *testing.T) {
		m, owner, code, i := aFoundingToInterrupt(t)
		owner.ownerLog.stopAt = func(at ownerLogStep) error {
			if at == ownerLogSaved {
				i.set(func(i *interruptions) { i.unreachable = true })
			}
			return nil
		}
		_, a := adopt(t, owner, m.srv.URL, code, "")
		owner.ownerLog.stopAt = nil
		stateIs(t, a, store.AttemptCommitSent)
		i.set(func(i *interruptions) { i.unreachable = false })
		_, a = abandon(t, owner, a.ID)
		stateIs(t, a, store.AttemptAbandoned)
		if a.Reason != reasonAbandoned {
			t.Fatalf("an abandon the machine confirmed says %q", a.Reason)
		}
		if x, _, _ := owner.DataStore.MachineOwnerIdentity(a.OwnerAID); x.GivenUpFor != a.MachineAID {
			t.Fatal("the owner identity was not given up")
		}
		if id, _ := m.DataStore.GetIdentity(); id != nil {
			t.Fatal("the machine founded after the cancellation")
		}
	})

	t.Run("the machine cannot be reached, and later shows it committed", func(t *testing.T) {
		m, owner, i, a := committedUnheard(t)
		i.set(func(i *interruptions) { i.unreachable = true })
		_, a = abandon(t, owner, a.ID)
		stateIs(t, a, store.AttemptAbandoned)
		if a.Reason != reasonAbandonedOutcomeUnknown {
			t.Fatalf("an abandon with the machine unreachable says %q", a.Reason)
		}
		if x, _, _ := owner.DataStore.MachineOwnerIdentity(a.OwnerAID); x.GivenUpFor != a.MachineAID {
			t.Fatal("the person's abandon did not give the owner identity up")
		}
		sign := func(target string) int {
			r, _ := ownerCall(t, owner, http.MethodPost, "/api/machines/owner/sign", mustJSON(t, map[string]interface{}{
				"owner_aid": a.OwnerAID, "method": "GET", "path": "/api/x", "body_b64": "", "for": target}), owner.handleSignAsAMachineOwner)
			return r.Code
		}
		// Given up, it signs nothing for M while this device has not
		// completed M's founding itself.
		if code := sign(a.MachineAID); code != http.StatusForbidden {
			t.Fatalf("a given-up owner identity signed for a machine not yet recorded: %d", code)
		}
		i.set(func(i *interruptions) { i.unreachable = false; delete(i.answer, "/api/pairing/exchanges/") })
		_, a = resume(t, owner, a.ID)
		stateIs(t, a, store.AttemptFounded)
		// It owns M, which it was given up for, and may sign for M alone
		// (ADR-087 Amendment 2).
		if code := sign(a.MachineAID); code != http.StatusOK {
			t.Fatalf("the owner identity could not sign for the machine it owns: %d", code)
		}
		if code := sign(aMachine); code != http.StatusForbidden {
			t.Fatalf("a given-up owner identity signed for another Identity Agent: %d", code)
		}
		_ = m
	})
}
