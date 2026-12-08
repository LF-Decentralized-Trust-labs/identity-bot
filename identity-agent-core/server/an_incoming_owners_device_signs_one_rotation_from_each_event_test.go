package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// An owner brought in signs a ceremony's rotation first. Where that ceremony
// then fails and the owners start another from the same establishment event,
// the incoming owner's device is held to the same rule as any owner's: it
// signs no different rotation from that event, and signs one only once the
// person confirms the earlier one is abandoned and it is past its bound.
// Fails when the incoming owner's signature is not recorded with the
// rotations this device signed from each establishment event.
func TestAnIncomingOwnersDeviceSignsOneRotationFromEachEstablishmentEvent(t *testing.T) {
	o := aFoundedOrganisation(t)
	org := o.servedOnItsSite(t)
	aid := o.a.MachineAID
	pat := adoptingOwner(t)

	code, c, body := o.start(t, `{"invite":["Pat"],"threshold":1}`)
	if code != http.StatusOK {
		t.Fatalf("start: %d %s", code, body)
	}
	founderTok, patTok := tokenOf(t, c, o.a.OwnerAID), tokenOf(t, c, "Pat")
	aPhoneRedeems(t, o.owner, org.URL, aid, founderTok)
	aPhoneRedeems(t, pat, org.URL, aid, patTok)
	o.m.completeCeremonyIfReady(o.ceremony(t))
	if code, out := aPhoneSigns(t, pat, org.URL, patTok, 1); code != http.StatusAccepted {
		t.Fatalf("Pat's signature: %d %s", code, out)
	}
	// The founding owner never signs, and the ceremony fails.
	if err := o.m.finishCeremony(ceremonyFailed, "the founding owner did not sign", ""); err != nil {
		t.Fatal(err)
	}

	// Another ceremony from the same establishment event, at a threshold of
	// two, makes a different rotation.
	code, c, body = o.start(t, `{"invite":["Pat"],"threshold":2}`)
	if code != http.StatusOK {
		t.Fatalf("start again: %d %s", code, body)
	}
	founderTok, patTok = tokenOf(t, c, o.a.OwnerAID), tokenOf(t, c, "Pat")
	aPhoneRedeems(t, o.owner, org.URL, aid, founderTok)
	aPhoneRedeems(t, pat, org.URL, aid, patTok)
	o.m.completeCeremonyIfReady(o.ceremony(t))
	read := whatAPhoneReads(t, pat, org.URL, patTok)
	raw, added, revealed := read.raw, read.added, read.revealed
	r := chi.NewRouter()
	pat.mountCeremonySigningRoutes(r)

	if a, code := askTheDeviceToAbandonAsTheTermsSay(t, r, patTok, raw, 2, added, revealed, false); a.code != http.StatusConflict ||
		code != refusedAsAnotherRotationSigned {
		t.Fatalf("the incoming owner's device was asked for a second rotation from the same event: %d %q (%s), want 409 %s",
			a.code, code, a.body, refusedAsAnotherRotationSigned)
	}
	if a, _ := askTheDeviceToAbandonAsTheTermsSay(t, r, patTok, raw, 2, added, revealed, true); a.code != http.StatusConflict ||
		!strings.Contains(a.body, "less than") {
		t.Fatalf("the incoming owner's device abandoned inside the bound: %d (%s), want 409", a.code, a.body)
	}
	theBoundIs(t, 0)
	if a, _ := askTheDeviceToAbandonAsTheTermsSay(t, r, patTok, raw, 2, added, revealed, true); a.code != http.StatusOK {
		t.Fatalf("past the bound and confirmed, the incoming owner's device did not sign: %d (%s)", a.code, a.body)
	}
}
