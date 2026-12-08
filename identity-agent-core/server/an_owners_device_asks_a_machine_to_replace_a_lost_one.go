package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/drivers"
	"identity-agent-core/internal/boundedread"
	"identity-agent-core/secureenclave"
)

// An owner's device asks a waiting machine to take the place of an
// organisation's machine that was lost or taken with no backup (rule 12). The
// waiting machine's side is a_machine_with_no_backup_is_replaced_through_its_owners.go.
//
// The device takes the machine's offer and checks its attestation, as a
// founding does, before it signs anything over it. It reads the
// organisation's log from what it keeps (the inception it checked when it
// founded the organisation, or the log it verified when it met the
// organisation) and adds what the log's witnesses hold beyond it: the old
// machine is gone, so its address is not asked. It asks as the owner identity
// of its own that the organisation's log names as an owner (ADR-030 Amendment 5), and
// sends nothing for an organisation whose log names none of them. What it
// sends starts the owners' ceremony on the waiting machine; nothing changes
// until owners who meet the threshold in force have signed.

// replaceAMachineAsk is what a person asks for when they replace their
// organisation's lost machine with one waiting to be owned.
type replaceAMachineAsk struct {
	BoxURL string `json:"box_url"`
	// AdoptionCode is the claim code the waiting machine showed, or was set
	// up with.
	AdoptionCode string `json:"adoption_code"`
	// AcceptedMeasurements is software this owner accepts for this
	// replacement only, as hex, added to the standing policy.
	AcceptedMeasurements []string `json:"accepted_measurements,omitempty"`
}

func (s *CoreServer) handleAskToReplaceAMachine(w http.ResponseWriter, r *http.Request) {
	organisation := chi.URLParam(r, "aid")
	var ask replaceAMachineAsk
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&ask); err != nil || ask.BoxURL == "" || ask.AdoptionCode == "" {
		writeError(w, http.StatusBadRequest, "Missing box_url or adoption_code",
			`send {"box_url": "http://…", "adoption_code": "…"}: the waiting machine and the code it showed`)
		return
	}
	box := strings.TrimRight(ask.BoxURL, "/")

	// THE ORGANISATION'S LOG, AS THIS DEVICE KEEPS IT AND ITS WITNESSES HOLD
	// IT: the same reading the waiting machine makes (theWholeLogOf).
	kept := s.theOrganisationsKeptLog(organisation)
	if len(kept) == 0 {
		writeCoded(w, http.StatusConflict, "This device keeps no log of that organisation", codeNotAnOwner,
			"this device neither founded "+organisation+" nor verified its log when it joined it, so it cannot say what the owners would change")
		return
	}
	whole, why, status, code := s.theWholeLogOf(organisation, kept)
	if why != "" {
		writeCoded(w, status, "The organisation's log cannot be read", code, why)
		return
	}
	_, kel, _, err := theLogOf(whole)
	if err != nil {
		writeError(w, http.StatusConflict, "The organisation's log cannot be read", err.Error())
		return
	}
	owner, err := s.theOwnerIdentityTheLogNames(kel)
	if err != nil {
		writeError(w, http.StatusConflict, "The organisation's owners cannot be read", err.Error())
		return
	}
	if owner == "" {
		writeCoded(w, http.StatusForbidden, "Not an owner", codeNotAnOwner,
			"the organisation's log names no owner identity this device holds, so it cannot ask for the organisation's machine to be replaced")
		return
	}

	// THE WAITING MACHINE PROVES WHAT IT IS before anything is signed over
	// its key: sealed hardware running software this owner accepts vouches
	// for the key it offers (checkTheOffersReport). Which machine it is rests
	// on the claim code.
	client := foundingClient()
	offer, err := boxPairingBegin(client, box)
	if err != nil {
		writeError(w, http.StatusBadGateway, "The machine did not offer its keys", err.Error())
		return
	}
	accept, err := s.acceptableFor(attemptParams{adoptRequest: adoptRequest{AcceptedMeasurements: ask.AcceptedMeasurements}})
	if err != nil {
		writeError(w, http.StatusBadRequest, "Unreadable measurement", err.Error())
		return
	}
	if _, _, err := checkTheOffersReport(offer, accept, s.verifySNPChain); errors.Is(err, secureenclave.ErrChainUnavailable) {
		writeError(w, http.StatusServiceUnavailable, "The machine's proof cannot be checked yet", err.Error())
		return
	} else if err != nil {
		writeCoded(w, http.StatusConflict, "The machine did not prove what it is", reasonAttestationRefused, err.Error())
		return
	}
	if status, err := boxExpectOwner(client, box, ask.AdoptionCode, owner); err != nil {
		writeError(w, http.StatusBadGateway, "The machine would not be told whom to expect",
			http.StatusText(status)+": "+err.Error())
		return
	}

	key, ownerKEL, err := s.ownerIdentityProof(owner)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "The owner identity cannot be presented", err.Error())
		return
	}
	// The request names the ceremony it starts, the establishment event it
	// follows and when it expires, so it starts that one ceremony and no
	// later one.
	from, _ := newestEstablishmentOf(kel)["d"].(string)
	asked := replacementSigned{ExchangeID: offer.ExchangeID, Challenge: offer.Challenge, Organisation: organisation,
		MachineKey: offer.PublicKey, Ceremony: genInviteToken(), From: from,
		ExpiresAt: ceremonyNow().Add(replacementRequestLifetime).UTC().Format(time.RFC3339)}
	sig, err := s.signAsOwnerIdentity(owner, replacementText(asked))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "The request cannot be signed", err.Error())
		return
	}
	sealKeys, sealOwnerBytes, err := s.ownerBackupSealPublicKeys(owner)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "The machine would be left with no way to back up", err.Error())
		return
	}
	body, _ := json.Marshal(replaceAMachineRequest{
		ExchangeID: offer.ExchangeID, AdoptionCode: ask.AdoptionCode,
		OwnerAID: owner, OwnerPublicKey: key, OwnerKEL: ownerKEL, OwnerSignature: sig,
		Ceremony: asked.Ceremony, From: asked.From, ExpiresAt: asked.ExpiresAt,
		Organisation: organisation, Log: whole,
		BackupSealPublicKeysB64: sealKeys, BackupSealOwnerBytesB64: sealOwnerBytes,
	})
	resp, err := client.Post(box+"/api/pairing/replace", "application/json", bytes.NewReader(body))
	if err != nil {
		writeError(w, http.StatusBadGateway, "The machine could not be asked", err.Error())
		return
	}
	defer resp.Body.Close()
	// The machine's answer is passed on as it gave it: the ceremony and one
	// invite per owner, for each owner's device to accept, or why it refused.
	var answer map[string]any
	if err := boundedread.Decode(resp.Body, boundedread.Document, &answer); err != nil {
		writeError(w, http.StatusBadGateway, "The machine's answer cannot be read", err.Error())
		return
	}
	answer["owner_aid"] = owner
	writeJSONStatus(w, resp.StatusCode, answer)
}

// theOrganisationsKeptLog is the log of organisation this device keeps and
// that verifies: the inception it checked when it founded the organisation,
// else the log it verified when it met it as a contact. Nil when it keeps
// neither.
func (s *CoreServer) theOrganisationsKeptLog(organisation string) []map[string]interface{} {
	if started, err := s.whereTheIdentityStarted(organisation); err == nil {
		return started
	}
	rec, err := s.DataStore.GetContactKEL(organisation)
	if err != nil || rec == nil || !rec.KelVerified || len(rec.KEL) == 0 {
		return nil
	}
	msgs, err := drivers.SignedMessagesFromRecords(rec.KEL)
	if err != nil {
		return nil
	}
	if _, err := drivers.VerifiedLogOf(organisation, msgs); err != nil {
		return nil
	}
	return rec.KEL
}

// theOwnerIdentityTheLogNames is the owner identity this device holds, and
// has not given up, that kel names as an owner (ADR-030 Amendment 5). It never mints
// one, and answers "" where it holds none.
func (s *CoreServer) theOwnerIdentityTheLogNames(kel []map[string]interface{}) (string, error) {
	named, err := drivers.OwnersFromKEL(kel)
	if err != nil {
		return "", err
	}
	mine, err := s.DataStore.MachineOwnerIdentities()
	if err != nil {
		return "", err
	}
	for _, id := range mine {
		if id.GivenUpFor == "" && slices.Contains(named, id.AID) {
			return id.AID, nil
		}
	}
	return "", nil
}
