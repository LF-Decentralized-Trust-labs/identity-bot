package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"identity-agent-core/asset"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/volume"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"
)

func (s *CoreServer) mountOwnerCeremonyRoutes(r chi.Router) {
	if s.assetHandler == nil {
		return
	}
	r.Route("/owners", func(r chi.Router) {
		r.Get("/", s.handleListOwners)
		r.Get("/authority", s.handleOwnerAuthority)
		r.Get("/ceremony", s.handleGetCeremony)
		r.Post("/ceremony", s.handleStartCeremony)
		r.Delete("/ceremony", s.handleAbandonCeremony)
	})
	// Where an owner's device reads and signs the change. They write no
	// roster, so they are served here and not with the invitation routes,
	// which an extension that owns the roster serves in the core's place.
	r.Get("/signer/invites/{token}/ceremony-event", s.handleCeremonyEvent)
	r.Get("/signer/invites/{token}/ceremony-terms", s.handleCeremonyTerms)
	r.Post("/signer/invites/{token}/ceremony-signature", s.handleCeremonySignature)
}

// handleListOwners reports who this identity answers to, read from its own log.
func (s *CoreServer) handleListOwners(w http.ResponseWriter, r *http.Request) {
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		writeError(w, http.StatusConflict, "No identity", "this agent has no identity yet")
		return
	}
	owners, err := s.ownersOfOwnIdentity(identity.AID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not read the owners", err.Error())
		return
	}
	signed := s.verifiedOwnerNames(identity.AID, owners)
	names := map[string]string{}
	for aid, v := range signed {
		names[aid] = v.Name
	}
	writeJSON(w, map[string]interface{}{
		"aid":    identity.AID,
		"owners": owners,
		// Names only for owners whose name checks out; see verifiedOwnerNames.
		"owner_names": names,
		// The vouch each name came from, so the device holding the owner's key
		// can verify the name itself instead of trusting this computer.
		"owner_name_vouches": signed,
	})
}

func (s *CoreServer) handleGetCeremony(w http.ResponseWriter, r *http.Request) {
	ceremonyMu.Lock()
	c, err := s.loadCeremony()
	ceremonyMu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not read the ceremony", err.Error())
		return
	}
	if c == nil {
		writeJSON(w, map[string]interface{}{"ceremony": nil})
		return
	}
	writeJSON(w, map[string]interface{}{
		"ceremony":    c,
		"outstanding": c.Outstanding(),
	})
}

// handleStartCeremony begins a change of who owns the organisation: people
// brought in, owners removed, the threshold changed, or the identity handed to
// its owners.
//
// It mints one invite per owner who may take part, the owners named now
// included, each carrying the same signed offer the founding-signer flow
// already uses, so what the organisation's Identity Agent renders is the QR code that machinery
// already produces, and every owner's device follows a path it already knows
// how to walk.
// refusedAsAHandOverCannotStartYet is the code of the answer refusing to
// start a hand-over.
const refusedAsAHandOverCannotStartYet = "a_hand_over_cannot_start_yet"

// handOversAreBuilt is false in every build: a ceremony does not start a
// hand-over, and an owner's device does not sign one (whatRule6RefusesOf),
// until a handed-over organisation can rotate again through its owners'
// devices. Only the tests of what a handed-over log does set it
// (aHandOverMayStart).
var handOversAreBuilt = settingOf(false)

func (s *CoreServer) handleStartCeremony(w http.ResponseWriter, r *http.Request) {
	var req struct {
		// Invite names the people being brought in. Names are for the person
		// running the ceremony to tell one QR code from another; nothing
		// cryptographic depends on them.
		Invite []string `json:"invite"`
		// Remove is owners named now that the rotation will no longer name.
		Remove []string `json:"remove"`
		// Threshold is how many of the resulting owners must act in the next
		// rotation. Omitted means everybody, which is the safe reading of an
		// unstated intention.
		Threshold int `json:"threshold"`
		// HandOver ends the ceremony with no machine key listed: see
		// OwnerCeremony.HandOver.
		HandOver bool `json:"hand_over"`
		// NewMachineKey lists the machine's key at its next generation: see
		// OwnerCeremony.NewMachineKey. Asked alone, it changes nothing else,
		// and the threshold stays the one in force.
		NewMachineKey bool `json:"new_machine_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Bad request", err.Error())
		return
	}

	var names []string
	for _, n := range req.Invite {
		if strings.TrimSpace(n) != "" {
			names = append(names, strings.TrimSpace(n))
		}
	}
	if len(names) == 0 && len(req.Remove) == 0 && req.Threshold == 0 && !req.HandOver && !req.NewMachineKey {
		writeError(w, http.StatusBadRequest, "Nothing to change",
			"name a person to bring in, an owner to remove, a threshold, a hand-over, or a new key for the machine")
		return
	}
	// A HAND-OVER WAITS. After one, no device of this core makes or signs a
	// rotation of the organisation, an interaction or a new machine key
	// (ownersWhoNameTheMachinesKey refuses every ceremony, replacement and
	// recovery from such a log), so the owners could change nothing more
	// through their devices. It is refused until a handed-over organisation
	// can rotate again through them (ADR-087 Amendment 6, "Limits"). The
	// code that makes and reads a handed-over log stays: owners who sign
	// outside these devices can still make one.
	if req.HandOver && !handOversAreBuilt.get() {
		jsonreply.Write(w, http.StatusConflict, ErrorResponse{Error: "A hand-over cannot be started yet",
			Details: "after a hand-over the owners' devices can neither sign for the organisation nor name a new machine key, " +
				"so the organisation could change nothing more through them; keep the machine's key and change the owners instead",
			Code: refusedAsAHandOverCannotStartYet})
		return
	}
	if req.HandOver && req.NewMachineKey {
		writeError(w, http.StatusBadRequest, "A hand-over lists no machine key",
			"a hand-over names no key for the machine, so it cannot name a new one")
		return
	}

	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		writeError(w, http.StatusConflict, "No identity",
			"an identity must exist before who controls it can change")
		return
	}
	// Changing who owns it ends in a rotation the machine signs, which is not
	// done here where the identity's key is on another device.
	if err := s.mayRotateHere(identity.AID); err != nil {
		writeKeyNotHeldHere(w)
		return
	}
	existing, err := s.ownersOfOwnIdentity(identity.AID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not read the current owners", err.Error())
		return
	}
	if len(existing) == 0 {
		// An identity with no owner anchored at inception can never acquire
		// one — that is the rule the whole ownership design rests on, and a
		// ceremony that appeared to work here would be promising the
		// impossible.
		writeError(w, http.StatusConflict, "This identity has no owners",
			"only an identity founded with an owner can change who owns it")
		return
	}
	owners, newest, err := s.theOrganisationsOwnersNow(identity.AID)
	if err != nil {
		writeError(w, http.StatusConflict, "The owners cannot change this organisation", err.Error())
		return
	}

	// Who is removed: owners named now, each once, and never all of them.
	removed := map[string]bool{}
	for _, aid := range req.Remove {
		named := false
		for _, o := range owners {
			if o.AID == aid {
				named = true
			}
		}
		if !named || removed[aid] {
			writeError(w, http.StatusBadRequest, "Not an owner to remove",
				fmt.Sprintf("%s is not an owner this organisation names, or is named twice", aid))
			return
		}
		removed[aid] = true
	}

	// The threshold is over the owners the rotation names: those who stay and
	// those brought in. The machine is never a party to it.
	total := len(owners) - len(removed) + len(names)
	if total < 1 {
		writeError(w, http.StatusBadRequest, "No owner would be left",
			"an organisation is always owned: remove fewer owners, or bring somebody in")
		return
	}
	threshold := req.Threshold
	if threshold == 0 && len(names) == 0 && len(removed) == 0 {
		// Nothing about the owners changes, so neither does how many of
		// them must act.
		if inForce, err := theOwnersThresholdInForce(rawJSON(newest["nt"]), len(owners)); err == nil {
			threshold = inForce
		}
	}
	if threshold == 0 {
		threshold = total
	}
	if len(names) > 0 && total > volume.MostOwnerKeys {
		writeError(w, http.StatusConflict, "Too many owners",
			fmt.Sprintf("an Identity Agent's backups and its volume open for at most %d owners, and this change would leave %d",
				volume.MostOwnerKeys, total))
		return
	}
	if threshold < 1 || threshold > total {
		writeError(w, http.StatusBadRequest, "Impossible threshold",
			fmt.Sprintf("a threshold of %d cannot be met by %d owners: it is from 1 to the number of owners", threshold, total))
		return
	}

	// The owners who stay must be able to meet the threshold the event before
	// set: a removed owner's key is not listed, so their signature cannot
	// count. Where they cannot, they lower the threshold together first.
	priorNt := rawJSON(newest["nt"])
	var staying []int
	for j, o := range owners {
		if !removed[o.AID] {
			staying = append(staying, 2*j, 2*j+1)
		}
	}
	if met, err := keri.SatisfiesThreshold(priorNt, staying); err != nil || !met {
		writeError(w, http.StatusConflict, "The owners who stay cannot make this change",
			"the owners who stay do not meet the threshold the organisation's keys now need; lower the threshold first, "+
				"with every owner, then remove")
		return
	}
	from, _ := newest["d"].(string)

	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()

	// The ceremony before this one is written over below, so what it had still
	// to record is recorded first.
	if last, lerr := s.loadCeremony(); lerr == nil && last != nil {
		if err := s.finishWhatACeremonyLeft(last); err != nil {
			writeError(w, http.StatusServiceUnavailable, "What the last ceremony left could not be finished", err.Error())
			return
		}
	}
	if current, lerr := s.loadCeremony(); lerr == nil && current != nil && (current.Status == ceremonyCollecting || current.Status == ceremonySigning) {
		// One at a time. Two overlapping ceremonies would each rotate from a key
		// set the other had already replaced, and the second would fail at the
		// end — after everybody had signed.
		waiting := "still waiting on: " + strings.Join(current.Outstanding(), ", ")
		if current.Status == ceremonySigning {
			waiting = "everybody has accepted and it is waiting for their devices to sign"
		}
		writeError(w, http.StatusConflict, "A ceremony is already under way",
			waiting+". Abandon it first if it is stale.")
		return
	}

	c := &OwnerCeremony{
		ID:                 genInviteToken(),
		Threshold:          threshold,
		HandOver:           req.HandOver,
		NewMachineKey:      req.NewMachineKey,
		From:               from,
		PriorNextThreshold: priorNt,
		Status:             ceremonyCollecting,
		StartedAt:          time.Now().UTC(),
	}
	for aid := range removed {
		c.Remove = append(c.Remove, aid)
	}
	sort.Strings(c.Remove)
	ownerNames := s.verifiedOwnerNames(identity.AID, existing)
	for j, o := range owners {
		if removed[o.AID] {
			continue
		}
		name := "the owner " + o.AID
		if v, ok := ownerNames[o.AID]; ok && v.Name != "" {
			name = v.Name
		}
		token, url, ierr := s.mintOwnerInvite(r, name, identity.AID, c.ID)
		if refuseWhileARecoveryIsPutBack(w, ierr) {
			return
		}
		if ierr != nil {
			writeError(w, http.StatusInternalServerError, "Could not mint an invite", ierr.Error())
			return
		}
		c.Invited = append(c.Invited, CeremonyInvitee{Name: name, Token: token, InviteURL: url,
			Existing: true, OwnerAID: o.AID, Place: j, Committed: o.Next})
	}
	for _, name := range names {
		token, url, ierr := s.mintOwnerInvite(r, name, identity.AID, c.ID)
		if refuseWhileARecoveryIsPutBack(w, ierr) {
			return
		}
		if ierr != nil {
			writeError(w, http.StatusInternalServerError, "Could not mint an invite", ierr.Error())
			return
		}
		c.Invited = append(c.Invited, CeremonyInvitee{Name: name, Token: token, InviteURL: url})
	}
	if err := s.saveCeremony(c); err != nil {
		writeError(w, http.StatusInternalServerError, "Could not record the ceremony", err.Error())
		return
	}

	writeJSON(w, map[string]interface{}{
		"ceremony": c,
		"note": "each owner scans their own code. Nothing changes until everybody brought in, and " +
			"enough of the owners named now, have, and no key material leaves their devices.",
	})
}

// handleAbandonCeremony throws away a ceremony that is not going to complete.
//
// Kept rather than deleted, so somebody who accepted an invitation into a
// ceremony that was later dropped can be shown what happened rather than left
// wondering why nothing changed.
func (s *CoreServer) handleAbandonCeremony(w http.ResponseWriter, r *http.Request) {
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()

	c, err := s.loadCeremony()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not read the ceremony", err.Error())
		return
	}
	if c != nil {
		// One whose rotation is in the key log is made, not abandoned.
		if err := s.finishWhatACeremonyLeft(c); err != nil {
			writeError(w, http.StatusServiceUnavailable, "What the last ceremony left could not be finished", err.Error())
			return
		}
	}
	if c == nil || (c.Status != ceremonyCollecting && c.Status != ceremonySigning) {
		writeError(w, http.StatusConflict, "Nothing to abandon", "no ceremony is under way")
		return
	}
	c.Status = ceremonyAbandoned
	c.Detail = "abandoned before it completed"
	if err := s.saveCeremony(c); err != nil {
		writeError(w, http.StatusInternalServerError, "Could not record it", err.Error())
		return
	}
	writeJSON(w, map[string]interface{}{"status": ceremonyAbandoned})
}

// mintOwnerInvite produces one invite and the URL that becomes its QR code.
//
// Deliberately the same machinery the founding-signer invite uses: the same
// invite record, the same signed offer, the same /i/{token} resolution. An
// incoming owner's agent already knows how to walk that path, and a second
// parallel invite format would be one more thing to keep in step.
func (s *CoreServer) mintOwnerInvite(r *http.Request, name, orgAID, ceremonyID string) (token, url string, err error) {
	publicURL := s.whereAnOwnersDeviceAnswers(r)
	if orgAID == "" {
		return "", "", fmt.Errorf("no organisation to invite an owner of")
	}
	orgOOBI := fmt.Sprintf("%s/public/oobi/%s", publicURL, orgAID)

	orgName := s.theNameThisOrganisationInvitesUnder()

	inv := asset.EmployeeInvite{
		Token: genInviteToken(), Role: "Owner", IsSigner: true,
		MaxUses: 1, SiteAID: orgAID, SiteOOBI: orgOOBI,
	}
	// Signed first: an invite that cannot be is not stored.
	askToken, err := s.mintSignerAsk(orgName, orgAID, orgOOBI, inv.Token, ceremonyID)
	if err != nil {
		return "", "", err
	}
	if err := s.assetHandler.Store.CreateEmployeeInvite(inv); err != nil {
		return "", "", err
	}
	return inv.Token, fmt.Sprintf("%s/i/%s", publicURL, askToken), nil
}

// completeCeremonyIfReady prepares the rotation once everybody brought in, and
// enough of the owners named now, have accepted.
//
// Called from the redemption path, so the last person to scan their code is the
// one whose acceptance completes it. Nobody has to remember to come back and
// press a button, and there is no window in which every owner has agreed and
// nothing has changed.
func (s *CoreServer) completeCeremonyIfReady(c *OwnerCeremony) {
	// A machine replacing an organisation's holds no identity yet: the
	// rotation is built from the log the replacement follows.
	if c.Replacement == nil {
		identity, err := s.DataStore.GetIdentity()
		if err != nil || identity == nil {
			_ = s.finishCeremony(ceremonyFailed, "this Identity Agent has no identity to rotate", "")
			return
		}
		if s.KeriDriver == nil {
			_ = s.finishCeremony(ceremonyFailed, "no KERI engine to rotate with", "")
			return
		}
		if err := s.mayRotateHere(identity.AID); err != nil {
			_ = s.finishCeremony(ceremonyFailed, err.Error(), "")
			return
		}
	}
	// The rotation is prepared here and signed by each owner's device, which
	// fetches it and answers with its signature (owner_ceremony_rotation.go).
	// The ceremony stays "signing" until the event is in the log: signing the
	// rotation here and adding it would need keys only the devices hold.
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	// The record handed in was read before the checks above, and the owner may
	// have abandoned in the meantime: preparing from it would save the stale
	// record over the abandonment and bring the ceremony back to life.
	if fresh, err := s.loadCeremony(); err != nil || fresh == nil || fresh.ID != c.ID || fresh.Status != ceremonyCollecting {
		return
	} else {
		c = fresh
	}
	if err := s.prepareCeremonyRotation(c); err != nil {
		c.Status, c.Detail = ceremonyFailed, err.Error()
		_ = s.saveCeremony(c)
	}
}

// digestsOf turns a set of next public keys into the digests a rotation commits
// to.
//
// Blake3, which is what this system content-addresses with everywhere, and what
// keripy derives an identifier from. A different hash here would produce
// commitments no rotation could ever satisfy.
func digestsOf(publicKeys []string) ([]string, error) {
	digests := make([]string, 0, len(publicKeys))
	for _, key := range publicKeys {
		if strings.TrimSpace(key) == "" {
			return nil, fmt.Errorf("an owner committed no successor key")
		}
		digests = append(digests, iacrypto.Blake3QB64Must([]byte(key)))
	}
	return digests, nil
}

// handleOwnerAuthority reports the owner this agent was sealed to.
//
// Different from the list next door, and the difference matters. That one reads
// the owners out of an identity's own key event log, which is the answer
// anybody outside can check — and it needs an identity to exist. This one is
// what was sealed in when somebody agreed to own this agent, which is the only
// answer available BEFORE the identity is founded.
//
// That gap is the whole reason this exists. An organisation about to be founded
// on a machine it does not own has to hand that machine its owner, and at that
// moment there is no key event log to read the owner out of. Without this the
// agreement was recorded and then unreadable, so the founding could not name
// the person who had just agreed to it.
//
// Public halves only: an identifier and a verification key. Both are things the
// owner hands out by design.
func (s *CoreServer) handleOwnerAuthority(w http.ResponseWriter, r *http.Request) {
	owner, err := s.ownerAuthority()
	if err != nil && !errors.Is(err, errNoOwnerSealed) {
		// A record that exists and cannot be read IS a fault, and saying "no
		// owner" to that would report a broken agent as an unclaimed one.
		writeError(w, http.StatusInternalServerError, "Could not read the owner", err.Error())
		return
	}
	if owner == nil || owner.AID == "" {
		// An answer, not a failure. An agent nobody has claimed is a real and
		// ordinary state, and it is the state a screen most needs to tell apart
		// from an error.
		writeJSON(w, map[string]interface{}{"owner": nil})
		return
	}
	writeJSON(w, map[string]interface{}{
		"owner": map[string]string{
			"aid":        owner.AID,
			"public_key": owner.PublicKey,
		},
	})
}

func genInviteToken() string {
	tb := make([]byte, 16)
	_, _ = rand.Read(tb)
	return hex.EncodeToString(tb)
}
