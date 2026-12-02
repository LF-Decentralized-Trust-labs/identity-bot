package server

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"identity-agent-core/recovery"
	"identity-agent-core/relay/relaytest"
	"identity-agent-core/secureenclave"
)

// aPersonsWitnessedIdentityOn founds, on a started person's device that holds
// its words' seed, an identity that names bob as its one witness, signed with
// the words' key through prepare and commit, and has bob take the founding.
func aPersonsWitnessedIdentityOn(t *testing.T, phone *CoreServer, bob *peerAgent) string {
	t.Helper()
	k0, k1 := theWordsKey(t, 0), theWordsKey(t, 1)
	code, out := call(t, phone, phone.handlePrepareEvent, "/api/events/prepare", map[string]any{
		"t": "icp", "k": []string{verkeyOf(k0)}, "kt": "1", "n": []string{digestOfSeed(t, k1)}, "nt": "1",
		"b": []string{bob.witnessKey}, "bt": "1"})
	if code != http.StatusOK {
		t.Fatalf("prepare a witnessed founding: %d %v", code, out)
	}
	icp := preparedBytes(t, out)
	if code, out := call(t, phone, phone.handleCommitEvent, "/api/events/commit", map[string]any{
		"raw_b64": base64.StdEncoding.EncodeToString(icp), "sigs": []string{appSign(t, k0, icp, true)}}); code != http.StatusCreated {
		t.Fatalf("commit a witnessed founding: %d %v", code, out)
	}
	aid := phone.thisIdentityAgentsIdentifier()
	bob.willWitnessFor(t, aid)
	takesTheFounding(t, phone, bob)
	return aid
}

// A recovery by the words onto a fresh person's device stores the words' seed
// when it begins restoring (act 1). Abandoned before it is live, it removes
// that seed again: the device is as it began, with no seed and no identity,
// and enrolled nowhere. The same recovery then runs to the end on that device.
func TestAnAbandonedRecoveryLeavesAPersonsDeviceWithNoSeed(t *testing.T) {
	rl := aPhonesWorld(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	front := frontOf(t, bob)

	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	aid := aPersonsWitnessedIdentityOn(t, phone, bob)
	archive, _ := theCopyKeptOnTheDevice(t, phone, "kept.iab")

	fresh := aStartedDevice(t, rl)
	pointTheBootstrapPoolAt(t, bob.witnessKey, front.url)
	front.closed.Store(true)
	if w := restoreThrough(t, fresh, archive, sealTestMnemonic, nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("the recovery did not wait for the witnesses: %d %s", w.Code, w.Body)
	}
	// While it waits: the words' seed is stored, and the device has not
	// enrolled at its relay, since the recovery is not live.
	holdsTheWordsSeed(t, fresh)
	fresh.waitUntilTheRelayWaits(t)
	theDeviceEnrolledNowhere(t, fresh, rl)
	// Its relay asked to start again while the recovery waits, as a start of
	// the process would ask, still waits: the device now holds a seed and an
	// identity, and is not yet that identity to anybody.
	fresh.startTheRelayAgain()
	fresh.waitUntilTheRelayWaits(t)
	theDeviceEnrolledNowhere(t, fresh, rl)

	if w := abandons(t, fresh, theOnlySession(t, fresh).ID, local); w.Code != http.StatusOK {
		t.Fatalf("the recovery was not abandoned: %d %s", w.Code, w.Body)
	}
	nothingWasMadeOn(t, fresh)
	if id, _ := fresh.DataStore.GetIdentity(); id != nil {
		t.Fatalf("an abandoned recovery left %+v", id)
	}

	// The same recovery again, with the witnesses reached.
	front.closed.Store(false)
	if w := restoreThrough(t, fresh, archive, sealTestMnemonic, nil); w.Code != http.StatusOK {
		t.Fatalf("the recovery after an abandoned one: %d %s", w.Code, w.Body)
	}
	if id, _ := fresh.DataStore.GetIdentity(); id == nil || id.AID != aid {
		t.Fatalf("the device holds %+v, not %s", id, aid)
	}
	holdsTheWordsSeed(t, fresh)
	fresh.waitForRelay(t)
}

// A recovery by the words onto a person's device that holds some other seed
// is refused when it starts, by its code: a person's seed is never replaced,
// by a restore no more than by a handover. No recovery is begun and nothing
// is written. On a device that already holds the words' seed and no identity
// (its front end handed the seed over first) the same recovery goes through.
func TestARecoveryOntoAPersonsDeviceThatHoldsAnotherSeedIsRefusedAtTheStart(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	aid := foundsWithTheWordsKey(t, phone)
	archive, _ := theCopyKeptOnTheDevice(t, phone, "kept.iab")

	other := aStartedDevice(t, rl)
	left := bytes.Repeat([]byte{0x5a}, 64)
	if _, err := secureenclave.StoreIdentityRootSeed(other.DataDir, left); err != nil {
		t.Fatal(err)
	}
	w := restoreThrough(t, other, archive, sealTestMnemonic, nil)
	if w.Code == http.StatusOK || codeOfTheAnswer(w) != recovery.CodeADifferentSeedIsHeld {
		t.Fatalf("a recovery onto a device that holds another seed: %d %s", w.Code, w.Body)
	}
	if held, _ := secureenclave.LoadRootSeed(other.DataDir); !bytes.Equal(held, left) {
		t.Fatal("the seed the device held was replaced")
	}
	if id, _ := other.DataStore.GetIdentity(); id != nil {
		t.Fatalf("an identity was written: %+v", id)
	}
	sessions := httptest.NewRecorder()
	other.buildRouter().ServeHTTP(sessions, local("GET", "/api/recovery/sessions", ""))
	if !strings.Contains(sessions.Body.String(), `"sessions":[]`) {
		t.Fatalf("a recovery was begun on a device that does not take its seed: %s", sessions.Body)
	}

	same := aStartedDevice(t, rl)
	if w := handsOver(t, same); w.Code != http.StatusCreated {
		t.Fatalf("handoff on the device recovered onto: %d %s", w.Code, w.Body)
	}
	if w := restoreThrough(t, same, archive, sealTestMnemonic, nil); w.Code != http.StatusOK {
		t.Fatalf("a recovery onto a device that already holds the words' seed: %d %s", w.Code, w.Body)
	}
	if id, _ := same.DataStore.GetIdentity(); id == nil || id.AID != aid {
		t.Fatalf("the device holds %+v, not %s", id, aid)
	}
	holdsTheWordsSeed(t, same)
	same.waitForRelay(t)
}

// theDeviceEnrolledNowhere fails if s recorded a relay enrolment.
func theDeviceEnrolledNowhere(t *testing.T, s *CoreServer, _ *relaytest.Relay) {
	t.Helper()
	for _, kind := range []relayKind{privateRelay, publicRelay} {
		if _, found, _ := loadRelayEnrollment(s.DataDir, kind.record); found {
			t.Fatalf("a %s relay enrolment was made before the recovery was live", kind.mode)
		}
	}
}
