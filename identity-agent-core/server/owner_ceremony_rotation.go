package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"identity-agent-core/drivers"
	"identity-agent-core/enrolsecret"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/keriengine"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"
)

// How an ownership ceremony's rotation is made (ADR-061 sections 3, 5 and 6,
// ADR-087 Amendment 6).
//
// A rotation that changes an organisation's owners needs signatures this
// Identity Agent cannot make: each owner's key is on their own device. So the
// ceremony does not build and add the event in one step. It PREPARES the
// event and leaves it held in the engine. Each owner's device then fetches the
// exact bytes, checks them against what it agreed to, signs, and returns its
// signature. When every owner who accepted has signed, the machine signs last,
// with the key the event lists first, and the engine adds the event through
// the one append path every other event takes.
//
// The machine signs last for a reason: its signature is the one the signing
// threshold needs, so the event is not made before every owner who agreed to
// it has signed, a person being brought in included. A hand-over lists no
// machine key, and the owners' signatures alone make it.
const stageFirst = "rot1"

// digestsFor is a classical next key's digest, then its post-quantum partner
// when the owner's device made one.
func digestsFor(nextKey, postQuantumDigest string) ([]string, error) {
	d, err := iacrypto.NextKeyDigest(nextKey)
	if err != nil {
		return nil, fmt.Errorf("a next key to commit to: %w", err)
	}
	if postQuantumDigest == "" {
		return []string{d}, nil
	}
	return []string{d, postQuantumDigest}, nil
}

// weightedNext is the next-keys threshold over groups of digests, where each
// group is one owner's and any one of its digests stands for the owner:
// threshold of len(groups) owners, each worth 1/threshold, with a flat count
// when every owner commits to one digest (ADR-061 section 6). Where every owner
// must act it is the plain form, one clause per owner ([["1","1"],...]), which
// older KERI implementations read; the nested form, which they do not, is kept
// for when only some owners must act.
func weightedNext(threshold int, groups [][]string) json.RawMessage {
	nested := false
	for _, g := range groups {
		if len(g) > 1 {
			nested = true
		}
	}
	if !nested {
		return json.RawMessage(fmt.Sprintf("%q", fmt.Sprintf("%x", threshold)))
	}
	if threshold >= len(groups) {
		clauses := make([]string, 0, len(groups))
		for _, g := range groups {
			ones := make([]string, len(g))
			for i := range ones {
				ones[i] = `"1"`
			}
			clauses = append(clauses, "["+strings.Join(ones, ",")+"]")
		}
		return json.RawMessage("[" + strings.Join(clauses, ",") + "]")
	}
	w := keriRatio(1, threshold)
	elements := make([]string, 0, len(groups))
	for _, g := range groups {
		ones := make([]string, len(g))
		for i := range ones {
			ones[i] = `"1"`
		}
		elements = append(elements, fmt.Sprintf(`{%q:[%s]}`, w, strings.Join(ones, ",")))
	}
	return json.RawMessage("[" + strings.Join(elements, ",") + "]")
}

// keriRatio is 1/n in lowest terms, as a weight is written.
func keriRatio(num, den int) string {
	if den <= 1 {
		return "1"
	}
	return fmt.Sprintf("%d/%d", num, den)
}

func countThreshold(n int) json.RawMessage {
	return json.RawMessage(fmt.Sprintf("%q", fmt.Sprintf("%x", n)))
}

// errNotInTheOwnersShape refuses a ceremony on an organisation whose newest
// establishment event does not list the machine's key and then one key per
// owner it names: its owners hold no key it can be rotated with.
var errNotInTheOwnersShape = errors.New("this organisation's key history does not pair each of its owners with a key, " +
	"so its owners cannot change its keys or its owners")

// theOrganisationsOwnersNow is the owners the newest establishment event of
// aid names, each with its key and pair, and that event's fields.
func (s *CoreServer) theOrganisationsOwnersNow(aid string) ([]drivers.NamedOwner, map[string]interface{}, error) {
	if s.KeriDriver == nil {
		return nil, nil, fmt.Errorf("no KERI engine to read the key history with")
	}
	kel, err := s.KeriDriver.GetKel(aid)
	if err != nil {
		return nil, nil, fmt.Errorf("could not read the key history: %w", err)
	}
	owners, ok := ownersWhoNameTheMachinesKey(kel.KEL)
	if !ok {
		return nil, nil, errNotInTheOwnersShape
	}
	for i := len(kel.KEL) - 1; i >= 0; i-- {
		switch kel.KEL[i]["t"] {
		case "icp", "rot", "dip", "drt":
			return owners, kel.KEL[i], nil
		}
	}
	return nil, nil, errNotInTheOwnersShape
}

// eventStrings reads a list of strings from a decoded event field, in either
// form the engine hands one over.
func eventStrings(v interface{}) []string {
	if list, ok := v.([]string); ok {
		return append([]string(nil), list...)
	}
	return stringsOf(v)
}

// ceremonyRotation is the rotation the ceremony makes: what Prepare builds it
// from.
//
// Read from the organisation's own log, never from what anybody sent: each
// owner named now who accepted takes the key they revealed and their new
// pair; each who did not is carried forward with the key and pair the log
// lists; each person brought in is added after them, by identifier; each owner
// removed is left out. The machine's key in force comes first, except in a
// hand-over.
func (s *CoreServer) ceremonyRotation(c *OwnerCeremony) (keriengine.PrepareRequest, error) {
	var identity *store.IdentityState
	var owners []drivers.NamedOwner
	var newest map[string]interface{}
	var aid string
	var err error
	if c.Replacement != nil {
		// A machine that waits to be owned, replacing the organisation's: the
		// owners and the event before are read from the log it follows.
		aid = c.Replacement.Organisation
		owners, newest, err = c.Replacement.theOwnersNow()
	} else {
		identity, err = s.DataStore.GetIdentity()
		if err != nil || identity == nil {
			return keriengine.PrepareRequest{}, fmt.Errorf("this Identity Agent has no identity to rotate")
		}
		aid = identity.AID
		owners, newest, err = s.theOrganisationsOwnersNow(identity.AID)
	}
	if err != nil {
		return keriengine.PrepareRequest{}, err
	}
	if d, _ := newest["d"].(string); d == "" || d != c.From {
		return keriengine.PrepareRequest{}, fmt.Errorf("the organisation's keys changed after this ceremony started, so it cannot be made")
	}
	removed := map[string]bool{}
	for _, aid := range c.Remove {
		removed[aid] = true
	}
	existing := map[string]CeremonyInvitee{}
	var incoming []CeremonyInvitee
	for _, inv := range c.Invited {
		if inv.Existing {
			existing[inv.OwnerAID] = inv
		} else {
			incoming = append(incoming, inv)
		}
	}
	if len(owners) != len(existing)+len(removed) {
		return keriengine.PrepareRequest{}, fmt.Errorf("the organisation names %d owners, and this ceremony started with %d", len(owners), len(existing)+len(removed))
	}
	ks := theOwnersKeyState{Threshold: c.Threshold}
	if !c.HandOver {
		keys := eventStrings(newest["k"])
		if len(keys) == 0 {
			return keriengine.PrepareRequest{}, errNotInTheOwnersShape
		}
		ks.MachineKey = keys[0]
		if c.Replacement != nil {
			// The key this machine offered, attested, which each owner's
			// device checks before it signs.
			ks.MachineKey = c.Replacement.Offer.PublicKey
		} else if c.NewMachineKey && c.Restore != nil {
			// A restore's ceremony: the key the restored machine named,
			// through the salt it made, which the opening names too.
			next, err := s.theRestoredMachinesNextKey(identity, keys[0])
			if err != nil {
				return keriengine.PrepareRequest{}, err
			}
			ks.MachineKey = next
		} else if c.NewMachineKey {
			next, err := s.theMachinesNextKey(identity, keys[0])
			if err != nil {
				return keriengine.PrepareRequest{}, err
			}
			ks.MachineKey = next
		}
	}
	for j, o := range owners {
		if removed[o.AID] {
			continue
		}
		inv, ok := existing[o.AID]
		if !ok || inv.Place != j {
			return keriengine.PrepareRequest{}, fmt.Errorf("the organisation names %s as an owner, and this ceremony did not start with that owner there", o.AID)
		}
		if !inv.Accepted() {
			ks.Owners = append(ks.Owners, anOwnersPlace{AID: o.AID, Key: o.Key, Next: o.Next, Carried: true})
			continue
		}
		next, err := digestsFor(inv.NextPublicKey, inv.NextPostQuantumDigest)
		if err != nil {
			return keriengine.PrepareRequest{}, fmt.Errorf("%s: %w", o.AID, err)
		}
		ks.Owners = append(ks.Owners, anOwnersPlace{AID: o.AID, Key: inv.PublicKey, Next: next})
	}
	// By identifier, so a device recomputes the layout from the owners it was
	// shown and never from the order this Identity Agent chose.
	sort.Slice(incoming, func(i, j int) bool { return incoming[i].OwnerAID < incoming[j].OwnerAID })
	for _, inv := range incoming {
		if !inv.Accepted() {
			return keriengine.PrepareRequest{}, fmt.Errorf("%s has not accepted", inv.Name)
		}
		next, err := digestsFor(inv.NextPublicKey, inv.NextPostQuantumDigest)
		if err != nil {
			return keriengine.PrepareRequest{}, fmt.Errorf("%s: %w", inv.Name, err)
		}
		ks.Owners = append(ks.Owners, anOwnersPlace{AID: inv.OwnerAID, Key: inv.PublicKey, Next: next})
	}
	keys, kt, next, nt, anchors, err := ks.rotation()
	if err != nil {
		return keriengine.PrepareRequest{}, err
	}
	return keriengine.PrepareRequest{Name: aid, Ilk: "rot", Keys: keys, Kt: kt, Next: next, Nt: nt, Anchors: anchors}, nil
}

// prepareCeremonyRotation builds the ceremony's rotation and records the event
// the owners' devices are to sign. Nothing signs it here yet: the machine
// signs last (theMachineSignsLast). Callers hold ceremonyMu.
func (s *CoreServer) prepareCeremonyRotation(c *OwnerCeremony) error {
	req, err := s.ceremonyRotation(c)
	if err != nil {
		return err
	}
	var raw []byte
	if c.Replacement != nil {
		if raw, err = c.Replacement.build(req); err != nil {
			return fmt.Errorf("the rotation could not be prepared: %w", err)
		}
	} else {
		committer, ok := s.KeriDriver.(eventCommitter)
		if !ok {
			return fmt.Errorf("no KERI engine here prepares events")
		}
		p, err := committer.Prepare(req)
		if err != nil {
			return fmt.Errorf("the rotation could not be prepared: %w", err)
		}
		raw = p.Raw
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		return err
	}
	c.Stage, c.PendingRawB64, c.PendingSAID, c.Status = stageFirst, base64.StdEncoding.EncodeToString(raw), ev.SAID, ceremonySigning
	since := ceremonyNow().UTC()
	c.StageSince = &since
	return s.saveCeremony(c)
}

// theMachineSignsLast adds the machine's signature, with the key the event
// lists first, once every owner who accepted has signed: held is the places
// of the keys the engine holds a signature for. It answers nil while an owner
// has still to sign, and in a hand-over, where no machine key is listed.
func (s *CoreServer) theMachineSignsLast(c *OwnerCeremony, committer eventCommitter, raw []byte, ev *keri.Event, held []int) (*keriengine.CommitResult, error) {
	if c.HandOver || len(ev.Keys) == 0 || !everyOwnerWhoAcceptedSigned(c, ev, held) {
		return nil, nil
	}
	// Read by place on purpose: the machine's own key is listed first
	// whenever the log lists it (ADR-087 Amendment 6).
	seed, err := s.ownSeedForKey(ev.Keys[0])
	if err != nil {
		return nil, fmt.Errorf("this machine cannot sign with the key the rotation lists for it: %w", err)
	}
	defer zero(seed)
	sig, err := keri.EncodeIndexedSignature(ed25519.Sign(ed25519.NewKeyFromSeed(seed), raw), keri.SignaturePlace{Index: 0, CurrentOnly: true})
	if err != nil {
		return nil, err
	}
	return s.commitAndNote(committer, ownAID(s), raw, ev, []string{sig})
}

// theMachinesNextKey is the key of the machine's own path at the generation
// after the one in force, for a rotation the owners name it in. inForce is the
// key the newest establishment event lists for the machine: where this machine
// does not make it, it makes no next key either.
func (s *CoreServer) theMachinesNextKey(identity *store.IdentityState, inForce string) (string, error) {
	root, err := storedRootSeed(s.DataDir)
	if err != nil {
		return "", fmt.Errorf("no key material to derive the machine's next key from: %w", err)
	}
	defer clear(root)
	path := ownKeyPathOf(identity)
	current, err := path.SigningSeed(root, identity.KeyGeneration)
	if err != nil {
		return "", err
	}
	made := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(current).Public().(ed25519.PublicKey))
	clear(current)
	if made != inForce {
		return "", fmt.Errorf("the key the organisation lists for its machine is not this machine's, so this machine names no new one")
	}
	next, err := path.SigningSeed(root, identity.KeyGeneration+1)
	if err != nil {
		return "", err
	}
	defer clear(next)
	return iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(next).Public().(ed25519.PublicKey)), nil
}

// ownAID is the name of the identity kept here, for the engine's calls.
func ownAID(s *CoreServer) string {
	if own, _ := s.DataStore.GetIdentity(); own != nil {
		return own.AID
	}
	return ""
}

// ceremonyForToken is the ceremony in the signing stage and the invitee whose
// invite code token is. Callers hold ceremonyMu.
func (s *CoreServer) ceremonyForToken(token string) (*OwnerCeremony, *CeremonyInvitee, int, error) {
	c, err := s.loadCeremony()
	if err != nil {
		return nil, nil, http.StatusInternalServerError, err
	}
	if c == nil || c.Status != ceremonySigning || token == "" {
		return nil, nil, http.StatusNotFound, fmt.Errorf("no ceremony is waiting for signatures")
	}
	for i := range c.Invited {
		if c.Invited[i].TokenDigest != "" && enrolsecret.Equal(token, c.Invited[i].TokenDigest) {
			return c, &c.Invited[i], 0, nil
		}
	}
	return nil, nil, http.StatusNotFound, fmt.Errorf("no ceremony is waiting for signatures")
}

// handleCeremonyEvent gives an invited owner's device the event it is to sign:
// the exact bytes, the stage, and what it needs to find its places in it. The
// device checks the bytes against what it agreed; nothing here is taken on
// trust. Public, reached by the invite code: see api_auth.go.
func (s *CoreServer) handleCeremonyEvent(w http.ResponseWriter, r *http.Request) {
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	s.noteALook(chi.URLParam(r, "token"))
	c, _, code, err := s.ceremonyForToken(chi.URLParam(r, "token"))
	if err != nil {
		writeError(w, code, "Nothing to sign", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, map[string]any{
		"stage": c.Stage, "hand_over": c.HandOver, "threshold": c.Threshold,
		"raw_b64": c.PendingRawB64, "d": c.PendingSAID,
	})
}

// ceremonyStatusForToken is where the ceremony the invite code belongs to has
// got to, in any state. Callers hold ceremonyMu.
func (s *CoreServer) ceremonyStatusForToken(token string) (status, detail string, ok bool) {
	c, err := s.loadCeremony()
	if err != nil || c == nil || token == "" {
		return "", "", false
	}
	for i := range c.Invited {
		if c.Invited[i].TokenDigest != "" && enrolsecret.Equal(token, c.Invited[i].TokenDigest) {
			return c.Status, c.Detail, true
		}
	}
	return "", "", false
}

// handleCeremonyTerms tells an invited owner's device who is taking part and on
// what terms, so the person is shown them before anything is signed and the
// device can hold the rotation to exactly them. Everything it says about the
// owners is what each of them handed over when they accepted; the event's own
// fields (identifier, place in the log, seals, witnesses) are read from the
// bytes waiting to be signed. Public, reached by the invite code.
func (s *CoreServer) handleCeremonyTerms(w http.ResponseWriter, r *http.Request) {
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	token := chi.URLParam(r, "token")
	s.noteALook(token)
	c, _, code, err := s.ceremonyForToken(token)
	if err != nil {
		// Not signing yet, or over: an owner's device that is waiting needs to tell
		// "the others have not all accepted" from "it was made" from "it was
		// dropped", so the state is said to the one holding a code of the
		// ceremony and to nobody else.
		if status, detail, ok := s.ceremonyStatusForToken(token); ok {
			// The detail is the Identity Agent's own words about why it failed, and says
			// when a hand-over stopped after its first rotation was made.
			jsonreply.Write(w, http.StatusOK, map[string]any{"status": status, "detail": detail})
			return
		}
		writeError(w, code, "Nothing to sign", err.Error())
		return
	}
	raw, err := base64.StdEncoding.DecodeString(c.PendingRawB64)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "The ceremony record is unreadable", err.Error())
		return
	}
	var ev struct {
		I  string            `json:"i"`
		S  string            `json:"s"`
		P  string            `json:"p"`
		Bt string            `json:"bt"`
		Br []string          `json:"br"`
		Ba []string          `json:"ba"`
		A  []json.RawMessage `json:"a"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		writeError(w, http.StatusInternalServerError, "The ceremony record is unreadable", err.Error())
		return
	}
	pending, err := keri.ParseEvent(raw)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "The ceremony record is unreadable", err.Error())
		return
	}
	var fields map[string]interface{}
	_ = json.Unmarshal(raw, &fields)
	named, _, err := drivers.OwnerSetFromEvent(fields)
	first := len(pending.Keys) - len(named)
	if err != nil || first < 0 || len(pending.NextDigest) != 2*len(named) {
		writeError(w, http.StatusInternalServerError, "The ceremony record is unreadable", "the rotation waiting does not pair each owner it names with a key")
		return
	}
	// One entry per owner the rotation names, in the order it names them,
	// read from the event itself: the key it lists for them and their pair.
	// Existing says the owner is named now; Carried that they are named now
	// and not taking part, so the key and pair are the ones the log lists.
	type owner struct {
		// Name is how an owner named now is shown. For an owner brought in it
		// is empty: the device that checks their binding statement shows the
		// name it carries (POST /api/redeemed-invites/ceremony-incoming-owners).
		Name string `json:"name"`
		// Label is, for an owner brought in, what the person who started the
		// ceremony typed for them. Nothing vouches for it: it is never shown
		// as the owner's name.
		Label    string   `json:"label,omitempty"`
		AID      string   `json:"aid"`
		Key      string   `json:"key"`
		Next     []string `json:"next"`
		Existing bool     `json:"existing"`
		Carried  bool     `json:"carried"`
		Signed   bool     `json:"signed"`
		// Binding is, for an owner taking part, their proof that Key and
		// Next are theirs: an owner brought in's identity signed it, an
		// owner named now signed it with the key they reveal. Null for a
		// carried owner, who binds nothing.
		Binding *anOwnersBinding `json:"binding"`
		// RotationSignature is, for an owner brought in who has signed this
		// rotation, their signature over it. Each owner named now signs only
		// once every owner brought in has (theIncomingOwnersSigned).
		RotationSignature string `json:"rotation_signature,omitempty"`
	}
	owners := make([]owner, 0, len(named))
	for j, aid := range named {
		o := owner{AID: aid, Key: pending.Keys[first+j], Next: pending.NextDigest[2*j : 2*j+2]}
		for _, inv := range c.Invited {
			if inv.OwnerAID == aid {
				o.Existing = inv.Existing
				if inv.Existing {
					o.Name = inv.Name
				} else {
					o.Label = inv.Name
				}
				o.Carried = inv.Existing && !inv.Accepted()
				o.Signed = inv.Accepted() && inv.SignedStage == c.Stage
				if !o.Carried {
					o.Binding = inv.Binding
				}
				if !inv.Existing {
					if o.Signed && len(inv.RotationSigs) > 0 {
						o.RotationSignature = inv.RotationSigs[0]
					}
				}
			}
		}
		owners = append(owners, o)
	}
	machineKey := ""
	if first == 1 {
		machineKey = pending.Keys[0]
	}
	removed := c.Remove
	if removed == nil {
		removed = []string{}
	}
	jsonreply.Write(w, http.StatusOK, map[string]any{
		"status": c.Status,
		"stage":  c.Stage, "hand_over": c.HandOver, "threshold": c.Threshold,
		"aid": ev.I, "sn": ev.S, "prior": ev.P, "d": c.PendingSAID,
		// The establishment event the ceremony started from, which every
		// binding statement of an owner brought in names.
		"from":        c.From,
		"machine_key": machineKey, "new_machine_key": c.NewMachineKey, "removed": removed,
		"toad": ev.Bt, "cuts": ev.Br, "adds": ev.Ba, "anchors": ev.A,
		"owners": owners, "replacement": replacementTerms(c),
		// The approving owner's opening, where a restore opened the
		// ceremony: every owner's device checks the new machine key
		// against it (theMachineKeyIsTheOpenings).
		"restore_opening": restoreOpeningTerms(c),
		"machine_offer":   s.theNewMachineKeysOffer(c, machineKey),
		// The machine in force's proposal of its own next key, in a
		// routine change of it (whyTheNewMachineKeyIsNotProposed).
		"machine_proposal": s.theMachinesProposal(c, ev.I, machineKey),
	})
}

// theNewMachineKeysOffer is the attested offer of the new machine key a
// ceremony's rotation names, which each owner's device checks before it signs
// (theNewMachineKeyIsAttested), or nil where the rotation names none. In a
// replacement it is the waiting machine's offer; in a routine change of this
// machine's key it is this machine's hardware vouching for machineKey, its
// key at the next generation, and its backup signing key.
func (s *CoreServer) theNewMachineKeysOffer(c *OwnerCeremony, machineKey string) *pairingBeginResponse {
	switch {
	case c.Replacement != nil:
		return &c.Replacement.Offer
	case c.Restore != nil:
		// The attestation the approving owner's opening names.
		return theOpeningsOffer(c)
	case !c.NewMachineKey || machineKey == "":
		return nil
	}
	backupPub, err := secureenclave.BackupSigningPublicKey(s.DataDir)
	if err != nil {
		log.Printf("[ceremony] this machine cannot say what it signs its backups with, so its new key goes unattested: %v", err)
		return &pairingBeginResponse{PublicKey: machineKey}
	}
	offer := &pairingBeginResponse{PublicKey: machineKey, BackupSigningKey: base64.StdEncoding.EncodeToString(backupPub)}
	offer.Attestation = attestTheseKeys(offer.PublicKey, offer.BackupSigningKey)
	return offer
}

// handleCeremonySignature takes an owner's signature or signatures over the
// event in front of them. The engine adds the event when the signatures it
// holds meet both thresholds; until then it holds them. A signature that does
// not verify under the key it names is refused whoever sent it.
func (s *CoreServer) handleCeremonySignature(w http.ResponseWriter, r *http.Request) {
	var body struct {
		D    string   `json:"d"`
		Sigs []string `json:"sigs"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxKeyEventBody)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Sigs) == 0 {
		writeError(w, http.StatusBadRequest, "No signature", "send the event's digest as d and your signatures as sigs")
		return
	}
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	c, who, code, err := s.ceremonyForToken(chi.URLParam(r, "token"))
	if err != nil {
		writeError(w, code, "Nothing to sign", err.Error())
		return
	}
	// Named by digest so a signature made over another event cannot be taken
	// as one over this one.
	if body.D != c.PendingSAID {
		writeError(w, http.StatusConflict, "That is not the event waiting", "fetch the event again: it is now "+c.PendingSAID)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(c.PendingRawB64)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "The ceremony record is unreadable", err.Error())
		return
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "The ceremony record is unreadable", err.Error())
		return
	}
	if why := aSignatureNotTheirs(who, ev, body.Sigs); why != "" {
		writeError(w, http.StatusConflict, "That signature is not this invitation's", why)
		return
	}
	if c.Replacement != nil {
		s.takeAReplacementSignature(w, c, who, raw, ev, body.Sigs)
		return
	}
	committer, ok := s.KeriDriver.(eventCommitter)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "No KERI engine here prepares events", "")
		return
	}
	res, err := s.commitAndNote(committer, ownAID(s), raw, ev, body.Sigs)
	if err != nil {
		writeEventError(w, err)
		return
	}
	// Remembered so the person who started the ceremony can see whose device
	// has signed and whose has not, rather than only that it is waiting.
	if who != nil {
		who.SignedStage = c.Stage
		if !who.Existing {
			who.RotationSigs = body.Sigs
		}
		if err := s.saveCeremony(c); err != nil {
			writeError(w, http.StatusInternalServerError, "Could not record the ceremony", err.Error())
			return
		}
	}
	if res.Status == "waiting_for_signatures" {
		last, err := s.theMachineSignsLast(c, committer, raw, ev, res.Signed)
		if err != nil {
			c.Status, c.Detail = ceremonyFailed, "every owner signed, and the machine could not add its signature: "+err.Error()
			_ = s.saveCeremony(c)
			writeError(w, http.StatusInternalServerError, "The rotation could not be made", c.Detail)
			return
		}
		if last == nil || last.Status == "waiting_for_signatures" {
			jsonreply.Write(w, http.StatusAccepted, map[string]any{"status": res.Status, "signed": res.Signed, "keys": res.Keys})
			return
		}
		res = last
	}
	// The event is in the log, and the ceremony is done.
	if err := s.theCeremonyIsMade(c, res.SAID); err != nil {
		writeError(w, http.StatusInternalServerError, "The rotation was made, and the record of it could not be kept", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusCreated, map[string]any{"status": res.Status, "applied": true})
}

// theCeremonyIsMade records that c's rotation, said, is in the key log, and
// does what follows from it. Callers hold ceremonyMu.
func (s *CoreServer) theCeremonyIsMade(c *OwnerCeremony, said string) error {
	if c.HandOver {
		// After a hand-over nothing here signs for this identity. The record
		// already names an owner's key as the current one, so the key is read
		// as elsewhere; what is left is the signer a box installed.
		// The mark is a second write after the rotation's: if it is lost, the
		// record still names an owner's key, which already refuses every
		// signature and rotation here; the mark is what holds if that record
		// is ever put back.
		aid := ownAID(s)
		s.eventSigners.Delete(aid)
		if err := s.markHandedOver(aid); err != nil {
			return err
		}
	}
	c.Status, c.Detail, c.RotationSAID = ceremonyApplied, "", said
	c.AppliedAt = time.Now().UTC()
	c.Stage, c.PendingRawB64, c.PendingSAID = "", "", ""
	if c.Replacement != nil {
		// The log and the signatures are the identity's now; the ceremony
		// keeps no second copy of them.
		c.Replacement.Base, c.Replacement.Sigs = nil, nil
	}
	if err := s.saveCeremony(c); err != nil {
		return err
	}
	s.theBackupsFollowTheOwners(c)
	return nil
}

// finishWhatACeremonyLeft records what c's rotation changed where the machine
// stopped, or could not write, after the rotation was in its key log. Callers
// hold ceremonyMu. A restore's ceremony is the restore's to finish. An error
// is that whether c is made could not be told, or its being made not recorded.
func (s *CoreServer) finishWhatACeremonyLeft(c *OwnerCeremony) error {
	if c.Restore != nil {
		return nil
	}
	if c.Status == ceremonySigning && c.PendingSAID != "" {
		made, err := s.theLogHolds(c.PendingSAID)
		if err != nil {
			return fmt.Errorf("whether the owners' rotation is already made could not be read: %w", err)
		}
		if made {
			if err := s.theClaimerIsSealed(c); err != nil {
				return err
			}
			if err := s.theCeremonyIsMade(c, c.PendingSAID); err != nil {
				return fmt.Errorf("the owners' rotation is made, and the record of it could not be kept: %w", err)
			}
			return nil
		}
	}
	s.theBackupsFollowTheOwners(c)
	return nil
}

// theClaimerIsSealed seals the owner who asked for a replacement as the one
// this machine answers to, where it stopped before it had.
func (s *CoreServer) theClaimerIsSealed(c *OwnerCeremony) error {
	if c.Replacement == nil {
		return nil
	}
	if _, err := s.sealedOwnerAuthority(); !errors.Is(err, errNoOwnerSealed) {
		return err
	}
	return s.SealOwnerAuthority(OwnerAuthority{AID: c.Replacement.Claimer, PublicKey: c.Replacement.ClaimerKey})
}

// theLogHolds is whether this identity's key log holds the event said.
func (s *CoreServer) theLogHolds(said string) (bool, error) {
	aid := ownAID(s)
	if aid == "" {
		return false, nil
	}
	events, err := s.DataStore.GetEvents(aid)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(events, func(e store.EventRecord) bool {
		return jsonStringField([]byte(e.EventJSON), "d") == said
	}), nil
}

// aSignatureNotTheirs is why a signature handed in through who's invitation
// is not at the place of the key who accepted with, or "". Each owner hands
// in their own signature through their own invitation, so who has signed is
// said truly: another owner's signature, handed in through this invitation,
// is refused rather than counted as this owner's.
func aSignatureNotTheirs(who *CeremonyInvitee, ev *keri.Event, sigs []string) string {
	if who == nil || !who.Accepted() {
		return "this invitation has not been accepted, so no signature is handed in through it"
	}
	for _, sig := range sigs {
		at, err := keri.ParseIndexedSignature(sig)
		if err != nil {
			return "a signature is not an indexed signature: " + err.Error()
		}
		if at.At.Index < 0 || at.At.Index >= len(ev.Keys) || ev.Keys[at.At.Index] != who.PublicKey {
			return fmt.Sprintf("the signature at place %d is not by the key this invitation's owner accepted with; "+
				"each owner hands in their own signature through their own invitation", at.At.Index)
		}
	}
	return ""
}

// markHandedOver records on the identity that its keys now belong to its
// owners' devices, so nothing here goes on to derive one of them from the
// generation the record still holds. Saving it again is harmless.
func (s *CoreServer) markHandedOver(aid string) error {
	own, err := s.DataStore.GetIdentity()
	if err != nil || own == nil || own.AID != aid {
		return fmt.Errorf("no identity record for %s to mark", aid)
	}
	if own.HandedOver {
		return nil
	}
	own.HandedOver = true
	return s.DataStore.SaveIdentity(*own)
}
