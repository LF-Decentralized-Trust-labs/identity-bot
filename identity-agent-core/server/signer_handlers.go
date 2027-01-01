package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"identity-agent-core/asset"
	"identity-agent-core/devicekind"
	"identity-agent-core/enrolsecret"

	"github.com/go-chi/chi/v5"
)

func (s *CoreServer) mountSignerRoutes(r chi.Router) {
	if s.assetHandler == nil {
		return
	}
	// Under the parent "/api" router — relative paths.
	r.Route("/signer", func(r chi.Router) {
		r.Post("/invites", s.handleCreateSignerInvite)
		// Public: the signing individual's agent redeems here (t=4). There is
		// no lookup route: the Ask already says what it is for, and a read
		// that took the code in its path was reachable only by the owner,
		// who has no use for it.
		r.Post("/invites/{token}/redeem", s.handleRedeemSignerInvite)
	})
}

// handleCreateSignerInvite mints the founding-signer invite and its signed t=4
// Ask. The signer relates to the organisation's ROOT identity — no portal exists
// yet during onboarding. The organisation's app renders the returned URL as the
// QR or link a founding signer scans.
// HandleCreateSignerInvite is the founding-signer invite, exposed so an
// extension that owns the roster can mount this route without rebuilding it.
//
// Only the REDEEM half differs for such an extension, because only that half
// writes a roster. Minting the invite signs an Ask, as the organisation or, at
// a founding, with a key made for it (mintSignerAsk), and a second implementation of that is how a ceremony ends up
// recording a signature with no cryptographic force behind it.
func (s *CoreServer) HandleCreateSignerInvite(w http.ResponseWriter, r *http.Request) {
	s.handleCreateSignerInvite(w, r)
}

func (s *CoreServer) handleCreateSignerInvite(w http.ResponseWriter, r *http.Request) {
	publicURL := s.whereAnOwnersDeviceAnswers(r)
	// Mintable BEFORE the identity exists, which is the point.
	//
	// This used to refuse until the identity had been created, so the founding
	// signer could only ever be collected AFTERWARDS — and an owner can only be
	// anchored AT inception. The result was an organisation incepted owning
	// itself, with its real owner recorded in a file beside the database: the
	// precise arrangement the anchor was introduced to replace.
	//
	// So the invitation now names what the organisation WILL be rather than what
	// it is. Whoever scans it is agreeing to become the owner of an organisation
	// about to be created, which is a clearer and stronger commitment than
	// vouching for one that already exists without them.
	orgAID, orgOOBI, orgName := "", "", s.theNameThisOrganisationInvitesUnder()
	if id, _ := s.DataStore.GetIdentity(); id != nil {
		orgAID = id.AID
		orgOOBI = fmt.Sprintf("%s/public/oobi/%s", publicURL, id.AID)
	}

	inv := asset.EmployeeInvite{
		Token:    genInviteToken(),
		Role:     "Super Admin",
		IsSigner: true,
		MaxUses:  1, // a single founding signer
		SiteAID:  orgAID,
		SiteOOBI: orgOOBI,
	}
	// A name is required even when the identity is not, because the person
	// scanning has to be told what they are agreeing to own. An invitation
	// carrying neither an identifier nor a name says nothing at all.
	if orgAID == "" && strings.TrimSpace(orgName) == "" {
		http.Error(w,
			"name the organisation before inviting its owner — an invitation with no identifier and no name tells the person scanning nothing about what they would be taking on",
			http.StatusBadRequest)
		return
	}

	askToken, aerr := s.mintSignerAsk(orgName, orgAID, orgOOBI, inv.Token, "")
	if aerr != nil {
		if refuseWhileARecoveryIsPutBack(w, aerr) || refuseIfRootSeedRefused(w, aerr) {
			return
		}
		http.Error(w, aerr.Error(), http.StatusInternalServerError)
		return
	}
	// Stored last: an invite that cannot be signed is not kept.
	if err := s.assetHandler.Store.CreateEmployeeInvite(inv); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, map[string]interface{}{
		"invite": inv,
		"token":  askToken,
		"url":    fmt.Sprintf("%s/i/%s", publicURL, askToken),
	})
}

// theNameThisOrganisationInvitesUnder is the name an invitation to own this
// organisation shows: its organisation name, or the profile's name where it
// has none. A founding vouch is checked against it.
func (s *CoreServer) theNameThisOrganisationInvitesUnder() string {
	prof, _ := s.DataStore.GetProfile()
	if prof == nil {
		return ""
	}
	if prof.OrgName != "" {
		return prof.OrgName
	}
	return prof.FullName
}

// mintSignerAsk builds the signed offer a person scans, and returns the token
// that resolves to it.
//
// Extracted so the founding-signer invite and the owner ceremony mint the same
// thing. A second, parallel offer format would be one more thing to keep in
// step, and the agent on the other side already knows how to read this one.
// ceremonyID, for an invitation into an ownership ceremony, names that
// ceremony: an owner brought in names it in the statement binding their keys,
// and each owner's device takes part only in the ceremony its own invitation
// named.
func (s *CoreServer) mintSignerAsk(orgName, orgAID, orgOOBI, inviteToken, ceremonyID string) (string, error) {
	// The organisation's own logo, carried in the Ask body so the signer sees the
	// real business. It travels over the tunnel with the rest of the Ask, never
	// in the scanned code, which stays a bare pointer. Absent is fine — the
	// scanner then draws initials rather than a stand-in.
	orgLogo := ""
	if profile, perr := s.DataStore.GetProfile(); perr == nil && profile != nil {
		orgLogo = profile.Photo
	}
	fields := map[string]interface{}{
		"v":            "ASK1",
		"t":            4,
		"org_name":     orgName,
		"org_aid":      orgAID,
		"org_oobi":     orgOOBI,
		"site_aid":     orgAID,
		"site_oobi":    orgOOBI,
		"invite_token": inviteToken,
		"org_logo":     orgLogo,
		"ceremony_id":  ceremonyID,
	}
	// An organisation signs its own invite, where this Identity Agent is that
	// organisation and holds the key in force in its key log
	// (an_invite_is_signed_by_the_organisation_it_names.go).
	if id, _ := s.DataStore.GetIdentity(); id != nil && orgAID != "" && id.AID == orgAID {
		ask, err := s.signAnInviteAsThisOrganisation(fields, orgOOBI)
		switch {
		case err == nil:
			return keepAMintedAsk(ask)
		case errors.Is(err, errKeyElsewhere):
			// Its owners hold its keys, or have named another machine, or
			// somebody else rotated it: this one invites its owners as a
			// machine that holds none, below.
		default:
			// A key held here that cannot be read right now is a fault to
			// report, not an invite nobody new could answer.
			return "", err
		}
	}
	// Otherwise it is signed by an identifier made for this one use: an
	// invitation to found names no organisation, and a machine that would
	// replace or restore an organisation's own holds none of its keys. A
	// person's Identity Agent answers the first as the inviter's word, and
	// the second only as an owner the organisation's key log already names.
	_, pwOOBI, seed, err := s.mintPairwise("signer")
	if err != nil {
		return "", fmt.Errorf("mint signer: %w", err)
	}
	defer zero(seed)
	fields["signer_oobi"] = pwOOBI
	unsigned, err := json.Marshal(fields)
	if err != nil {
		return "", err
	}
	ask, err := signAsk(unsigned, seed)
	if err != nil {
		return "", fmt.Errorf("sign ask: %w", err)
	}
	return keepAMintedAsk(ask)
}

// keepAMintedAsk keeps a signed Ask under a new token, and returns the token
// that resolves to it.
func keepAMintedAsk(ask []byte) (string, error) {
	tb := make([]byte, 16)
	if _, rerr := rand.Read(tb); rerr != nil {
		return "", rerr
	}
	askToken := hex.EncodeToString(tb)
	mintedAsks.Lock()
	mintedAsks.m[askToken] = ask
	mintedAsks.Unlock()
	return askToken, nil
}

// SignerRedeemRequest is the body of a signer invite's redeem, as the
// redeemer's device sends it.
//
// Every field the redeem records comes from here, and Acceptance passes each one
// to SignerRedeemSigningInput: a field added here and recorded without being
// signed fails TestEveryFieldTheRedeemRecordsIsSigned, which reads this type.
//
// Exported for a project that mounts a redeem route of its own, because it
// keeps a roster of its own: it decodes this type, embedded in its own if it
// reads more (a photo, say), checks it with Missing and hands Acceptance to
// AcceptFoundingSigner. A field added here then reaches that route with no
// change there; a list of the fields kept beside this one would drop it, and
// the redeem would be refused, because every field is in what the redeemer
// signs.
type SignerRedeemRequest struct {
	PairwiseAID string `json:"pairwise_aid"`
	Name        string `json:"name"`
	OOBI        string `json:"oobi"`
	PublicKey   string `json:"public_key"`
	// The keys the person owns the organisation with: see OwnerKeys.
	OwnerKeys
	VouchSig     string `json:"vouch_sig"`
	VouchPayload string `json:"vouch_payload"`
	// BackupSealPublicKeyB64 is the X25519 key this organisation will seal
	// its archives to, so it can write backups it cannot itself read.
	//
	// Collected here because this is the moment the owner is present and
	// nowhere else is. An organisation holds its own signing seed and the
	// founder never sees it — there is no phrase to write down — so a
	// sealed archive only the owner can open is the ONLY way an
	// organisation survives losing the machine it runs on. Asking for it
	// later means a window where the answer is "it does not survive", so a
	// redeem without it is refused (aRedeemGivesABackupKey). It is a public
	// key made for this organisation alone, never the owner's recovery words.
	BackupSealPublicKeyB64 string `json:"backup_seal_public_key_b64,omitempty"`
	// BackupSealOwnerBytesB64 are the 32 bytes of the owner identity
	// BackupSealPublicKeyB64 belongs to, which the organisation writes in each
	// archive's header so the owner's recovery words alone find the key.
	// Sent whenever BackupSealPublicKeyB64 is.
	BackupSealOwnerBytesB64 string `json:"backup_seal_owner_bytes_b64,omitempty"`
	// MachineOwnerAID is the identity this owner will claim a rented
	// machine with, minted while they were here rather than at the moment
	// of claiming.
	//
	// A machine is told who may claim it before it starts, so the identity
	// has to exist before anybody asks for a machine -- and this is the
	// only moment the owner's device is in the conversation beforehand.
	// Optional: agreeing to own an organisation and never renting anything
	// is ordinary. At an invite to found an organisation that has no
	// identity yet it is required and is PairwiseAID: the person agrees as
	// the identity the organisation's black box is issued to.
	MachineOwnerAID string `json:"machine_owner_aid,omitempty"`
	// OwnerKEL and OwnerSignature prove that whoever redeems holds the
	// identity named in pairwise_aid: its key log, and its signature over
	// SignerRedeemSigningInput by the key that log puts in force. Without
	// them the invite token is the only thing asked for, and the token is
	// carried in a link.
	OwnerKEL       []map[string]interface{} `json:"owner_kel"`
	OwnerSignature string                   `json:"owner_signature"`
	// OwnerKeySignature is the owner key's own signature over the same text.
	OwnerKeySignature string `json:"owner_key_signature"`
	// OwnerBinding and OwnerBindingSignature are, for a person a ceremony
	// brings in, the statement binding their owner keys to this organisation
	// at the event the ceremony starts from, and their identity's signature
	// over it (an_incoming_owners_keys_are_its_own.go). Not part of the
	// redeem text: the statement is signed on its own.
	OwnerBinding          string `json:"owner_binding,omitempty"`
	OwnerBindingSignature string `json:"owner_binding_signature,omitempty"`
}

// Acceptance is the request as the owner half of a redeem takes it. Every field
// of the request but the proof itself is passed on, and is therefore in what
// the owner signs.
func (b SignerRedeemRequest) Acceptance(token string) SignerAcceptance {
	return SignerAcceptance{
		InviteToken:             token,
		PairwiseAID:             b.PairwiseAID,
		Name:                    b.Name,
		PublicKey:               b.PublicKey,
		OwnerKeys:               b.OwnerKeys,
		VouchSig:                b.VouchSig,
		VouchPayload:            b.VouchPayload,
		BackupSealPublicKeyB64:  b.BackupSealPublicKeyB64,
		BackupSealOwnerBytesB64: b.BackupSealOwnerBytesB64,
		OOBI:                    b.OOBI,
		MachineOwnerAID:         b.MachineOwnerAID,
		OwnerKEL:                b.OwnerKEL,
		OwnerSignature:          b.OwnerSignature,
		OwnerKeySignature:       b.OwnerKeySignature,
		OwnerBinding:            b.OwnerBinding,
		OwnerBindingSignature:   b.OwnerBindingSignature,
	}
}

// Missing refuses a redeem without the fields every redeem needs, before
// anything reaches into the roster: a request that cannot succeed should not
// touch anything on its way to being refused. A route answers it as a 400.
// The backup key is asked for by AcceptFoundingSigner, before it spends the
// invite.
func (b SignerRedeemRequest) Missing() error {
	if b.PairwiseAID == "" || b.VouchSig == "" {
		return errors.New("pairwise_aid and vouch_sig required")
	}
	// A signer without a public key cannot be sealed, and an organisation whose
	// owner cannot be verified is the condition this ceremony exists to prevent.
	if b.PublicKey == "" {
		return errors.New("public_key is required: without it this organisation could not verify its own owner, " +
			"which is the condition this ceremony exists to prevent")
	}
	return nil
}

// maxSignerRedeemBody bounds a redeem: a key log at its largest
// (maxKeyLogBody), and the photo the sign_org action declares it discloses
// (maxCarriedPictureBody), which a redeem carries although it does not record
// it. The
// number of events in the log is bounded separately, before it is checked.
// The body is bounded before it is decoded, and the invite token is checked
// only after decoding, so an oversized body never reaches or spends an invite.
const maxSignerRedeemBody = maxCarriedPictureBody + maxKeyLogBody

// handleRedeemSignerInvite is called by the signing individual's agent (t=4).
//
// It seals them as the organisation's owner authority, and records them on the
// roster as an active administrator.
//
// The sealing is the part that matters, and its absence was the bug. Redeeming
// used to write an employee row saying "Super Admin" and file a signature
// beside it as evidence — a string in a table with no cryptographic force.
// Nothing consulted it before acting, so ownerAuthority() fell through to its
// default of "this agent's own identity is the authority" and the organisation
// owned itself. On rented hardware that meant the box held the only key that
// mattered and nobody outside it could prove otherwise.
//
// Sealing here closes that by making the signer's key the one this agent
// answers to, which is what most operations already check.
func (s *CoreServer) handleRedeemSignerInvite(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	var body SignerRedeemRequest
	// Bounded before it is read. The body carries a key log, checked for
	// anybody who asks, and the photo the owner agreed to share.
	r.Body = http.MaxBytesReader(w, r.Body, maxSignerRedeemBody)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "the redeem is larger than one can be", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "the redeem is not readable", http.StatusBadRequest)
		return
	}
	if err := body.Missing(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	a := body.Acceptance(token)
	emp := asset.Employee{
		PairwiseAID:     a.PairwiseAID,
		MachineOwnerAID: a.MachineOwnerAID,
		Name:            a.Name,
		Role:            "Super Admin",
		Status:          "active",                  // founding signer is active immediately
		InviteToken:     enrolsecret.Digest(token), // the roster keeps no code
		OOBI:            a.OOBI,
		IsSigner:        true,
		VouchSig:        a.VouchSig,
		VouchPayload:    a.VouchPayload,
	}

	// Reads the invite, spends it, and hands it back if anything after fails.
	acc, err := s.AcceptFoundingSigner(a)
	if err != nil {
		http.Error(w, err.Error(), statusOfARefusedRedeem(err))
		return
	}

	// A repeat of the redeem that founded this organisation, whose answer was
	// lost: answered as the first was, with nothing written again here, unless the
	// founder's roster row is missing because the first redeem stopped after
	// the seal, before it was written.
	_, onTheRoster := s.assetHandler.Store.GetEmployee(emp.PairwiseAID)
	if !acc.Repeat || !onTheRoster {
		if err := s.assetHandler.Store.UpsertEmployee(emp); err != nil {
			// A repeat hands nothing back: the seal stands and the invite
			// stays spent, and the founder's next retry is answered again.
			if !acc.Repeat {
				_ = s.assetHandler.Store.ReleaseEmployeeInvite(token)
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}

	if acc.Ceremony {
		writeJSON(w, map[string]interface{}{
			"status":      "accepted",
			"owner":       body.PairwiseAID,
			"outstanding": acc.Outstanding,
		})
		return
	}
	writeJSON(w, map[string]string{
		"status": "active",
		"role":   "Super Admin",
		"owner":  body.PairwiseAID,
	})
}

// StatusOfARefusedRedeem is the HTTP status for a redeem AcceptFoundingSigner
// or VerifyEmployeeRedeem refused, so a route an overlay mounts answers as this core's own does.
func StatusOfARefusedRedeem(err error) int { return statusOfARefusedRedeem(err) }

func statusOfARefusedRedeem(err error) int {
	switch {
	case errors.Is(err, errCouldNotCheck):
		return http.StatusServiceUnavailable
	case errors.Is(err, ErrRedeemNotProven):
		return http.StatusForbidden
	case errors.Is(err, ErrRedeemMalformed), errors.Is(err, ErrInviteNotRedeemable):
		return http.StatusBadRequest
	case errors.Is(err, ErrAnOwnerIsSealed):
		return http.StatusConflict
	}
	return http.StatusInternalServerError
}

// SignerAcceptance is what somebody presented when they agreed to own an
// organisation.
type SignerAcceptance struct {
	InviteToken string
	PairwiseAID string
	// PublicKey is the key in force of the identity in PairwiseAID, which
	// signs this redeem: the person's identifier with the organisation
	// (purpose 2 of the key derivation contract), or, at an invite to found
	// an organisation that has no identity yet, the identity its black box is
	// issued to (purpose 8).
	PublicKey string
	OwnerKeys
	BackupSealPublicKeyB64  string
	BackupSealOwnerBytesB64 string
	// OOBI is where the owner's key event log can be fetched. It is what lets
	// the name they signed be shown beside them afterwards
	// (recordWhatNamesAnOwner). Optional: without it the owner is listed by
	// identifier only.
	OOBI string
	// MachineOwnerAID is the identity this owner will claim a rented machine
	// with, and Name, VouchSig and VouchPayload are what the roster shows for
	// this owner. Carried so that they are covered by what the owner signs, as
	// every field a redeem records is. At an invite to found an organisation
	// they are checked too: MachineOwnerAID is PairwiseAID, and the vouch is
	// the founding vouch (verifyTheFoundingVouch).
	MachineOwnerAID string
	Name            string
	VouchSig        string
	VouchPayload    string
	// OwnerKEL is the key log of the identity in PairwiseAID, and
	// OwnerSignature that identity's signature over SignerRedeemSigningInput by
	// the key the log puts in force. Required: an acceptance that does not
	// prove control of the identity it names is refused before anything is
	// recorded (a_founding_invite_is_redeemed_by_who_holds_the_key.go).
	OwnerKEL       []map[string]interface{}
	OwnerSignature string
	// OwnerKeySignature is OwnerKey's own signature over the same text, so
	// the owner key is shown to agree that it belongs with this identifier at
	// this invite.
	OwnerKeySignature string
	// OwnerBinding is the binding statement of a person a ceremony brings in,
	// and OwnerBindingSignature their identity's signature over it, by the key
	// OwnerKEL puts in force (anOwnersBindingStatement). Signed apart from
	// the redeem text, which names the invitation code: the statement is
	// served to the other owners, and names none.
	OwnerBinding          string
	OwnerBindingSignature string
}

// OwnerKeys are the keys a person owns an organisation with (purpose 7 of the
// key derivation contract), made from the identifier the organisation's key
// log names the owner by and distinct from that identifier's own key. None
// are given at an invite to found an organisation, whose log does not exist
// yet (ADR-030 Amendment 3). The organisation puts OwnerKey in its own
// list of keys and commits to OwnerNextKey with its post-quantum partner; in
// a hand-over, whose second rotation reveals OwnerNextKey, it commits to
// OwnerAfterNextKey. Public halves and digests only.
type OwnerKeys struct {
	OwnerKey                        string `json:"owner_key"`
	OwnerNextKey                    string `json:"owner_next_key"`
	OwnerNextPostQuantumDigest      string `json:"owner_next_post_quantum_digest"`
	OwnerAfterNextKey               string `json:"owner_after_next_key"`
	OwnerAfterNextPostQuantumDigest string `json:"owner_after_next_post_quantum_digest"`
}

// SignerAccepted says what agreeing turned out to mean: one more acceptance in
// a ceremony still collecting them, or the founding of an organisation.
type SignerAccepted struct {
	Ceremony bool
	// Who has not accepted yet, when a ceremony is still collecting.
	Outstanding []string
	// Repeat is a redeem of the founding invite that sealed this
	// organisation's owner, made again by that owner with the same key and a
	// valid proof, because the first answer was lost or was an error.
	// Nothing was recorded but the owner's backup key, where the first try
	// could not keep it: the caller answers as it did the first time and
	// writes nothing it already holds.
	Repeat bool
}

// AcceptFoundingSigner performs the OWNER half of a signer redemption, and
// writes no roster.
//
// The roster is deliberately not written here, because an organisation does not
// necessarily keep it where this core does. An extension may own the roster,
// and a founding signer written anywhere other than the roster in use is a
// signer nobody can see — which leaves founding unable to complete while every
// individual step reports success.
//
// What stays here is the ordering, which is the part that must not be
// reimplemented anywhere: the owner is sealed BEFORE the caller writes anybody
// down. If the roster were written first and sealing then failed, the
// organisation would look founded — an active Super Admin on the list — while
// answering to nobody but itself. Sealing first means a failure leaves an
// unfounded organisation that can be founded again, which is recoverable
// rather than misleading.
//
// THE INVITE IS READ AND SPENT HERE TOO, by its token, from this core's own
// store, and handed back if the redeem is refused. What kind of invite it is
// decides what the redeem must carry, so it is decided by the invite's own
// record and never by the request, and a caller that checked or counted the
// invite itself could let a redeem past the rules below. A caller writes its
// roster only after this returns without error, and for a Repeat only if the
// founder has no row yet.
func (s *CoreServer) AcceptFoundingSigner(a SignerAcceptance) (SignerAccepted, error) {
	accepted, err := s.acceptSignerAtItsInvite(a)
	if err == nil && !accepted.Repeat {
		// Every way of agreeing to own an organisation -- founding, joining
		// through an invite, or an ownership ceremony -- ends here, so the
		// record that lets the owner's name be shown is made once, here, for
		// this core's own redeem route and for an overlay's alike.
		s.recordWhatNamesAnOwner(a.PairwiseAID, a.OOBI)
	}
	return accepted, err
}

// ErrRedeemNotProven marks a refusal because the redeem did not prove control
// of the identity it named. Exported so that a route which redeems through
// AcceptFoundingSigner can tell it apart with errors.Is and answer 403, as
// this core's own route does, rather than 500.
var ErrRedeemNotProven = errors.New("the redeem does not prove control of the identity it names")

// ErrRedeemMalformed marks a refusal because what the redeem sent cannot be
// used as it is, such as owner bytes that do not go with the seal key, so the
// route answers 400 before anything is recorded.
var ErrRedeemMalformed = errors.New("the redeem sends something that cannot be used")

// ErrInviteNotRedeemable marks a refusal because of the invite itself: this
// core holds no such signer invite, it is used, expired or withdrawn, or it
// was an invitation to found an organisation that has since been founded.
var ErrInviteNotRedeemable = errors.New("the invite cannot be redeemed")

// ErrAnOwnerIsSealed marks a refusal because this Identity Agent already
// answers to an owner, or its key log names one, and a founding invite seals
// only the first: the route answers 409. An owner joins through an ownership
// ceremony.
var ErrAnOwnerIsSealed = errors.New("this Identity Agent answers to an owner already")

// acceptSignerAtItsInvite reads the invite a names, decides by its record what
// the redeem must carry, spends it, and accepts the signer, handing the invite
// back if the acceptance fails.
//
// AN INVITE MINTED WHILE THIS CORE HAD NO IDENTITY (its SiteAID is empty) is an
// invitation to found the organisation. Its redeem is made as the identity the
// organisation's black box will be issued to, which is also the identity
// named to claim it (machine_owner_aid equals pairwise_aid), gives no owner
// key, and carries a founding vouch. Once this core has an identity such an
// invite is refused: it was an invitation to found, and that is over.
//
// Every other invite is redeemed exactly as before: owner keys required, each
// shown to agree.
func (s *CoreServer) acceptSignerAtItsInvite(a SignerAcceptance) (SignerAccepted, error) {
	if s.assetHandler == nil {
		return SignerAccepted{}, fmt.Errorf("%w: this Identity Agent keeps no invites", ErrInviteNotRedeemable)
	}
	inv, ok := s.assetHandler.Store.GetEmployeeInvite(a.InviteToken)
	if !ok || !inv.IsSigner {
		return SignerAccepted{}, fmt.Errorf("%w: invalid signer invite", ErrInviteNotRedeemable)
	}
	// Before the invite is spent, and before a founder's repeat is answered as
	// done: without a backup key nobody could open this organisation's backups.
	if err := aRedeemGivesABackupKey(a); err != nil {
		return SignerAccepted{}, err
	}
	founding := inv.SiteAID == ""
	if founding {
		if s.thisIdentityAgentsIdentifier() != "" {
			return SignerAccepted{}, fmt.Errorf("%w: this was an invitation to found an organisation, "+
				"and the organisation has been founded since", ErrInviteNotRedeemable)
		}
		if err := aFoundingRedeemNamesOneIdentity(a); err != nil {
			return SignerAccepted{}, fmt.Errorf("%w: %v", ErrRedeemMalformed, err)
		}
		if err := aFoundingRedeemGivesNoOwnerKey(a); err != nil {
			return SignerAccepted{}, fmt.Errorf("%w: %v", ErrRedeemMalformed, err)
		}
		// AN OWNER IS SEALED ALREADY: only the founder asking again is
		// answered, whether or not the invite is still marked unspent. It can
		// be, when the roster could not be written after the seal and the
		// invite was handed back; the seal stands, so the founder's retry is
		// still a repeat, and the invite is spent now.
		if sealed, serr := s.sealedOwnerAuthority(); serr == nil && sealed != nil && sealed.AID != "" {
			if err := s.theFounderAsksAgain(a); err != nil {
				return SignerAccepted{}, err
			}
			_, rerr := s.assetHandler.Store.ReserveEmployeeInvite(a.InviteToken, true)
			switch {
			case rerr == nil, errors.Is(rerr, asset.ErrInviteExhausted):
			case errors.Is(rerr, asset.ErrInviteNotFound), errors.Is(rerr, asset.ErrInviteExpired):
				return SignerAccepted{}, fmt.Errorf("%w: invalid signer invite", ErrInviteNotRedeemable)
			default:
				return SignerAccepted{}, fmt.Errorf("the invite could not be redeemed: %w", rerr)
			}
			recorded, err := s.theFoundersBackupKeyIsRecorded(a)
			if err != nil {
				return SignerAccepted{}, theBackupKeyWasNotKept(err)
			}
			if recorded {
				// The first try stopped at the key, so what follows it was
				// not done either (AcceptFoundingSigner).
				s.recordWhatNamesAnOwner(a.PairwiseAID, a.OOBI)
			}
			return SignerAccepted{Repeat: true}, nil
		}
	}
	// Check and spend in one locked step; handed back below if the redeem fails.
	_, rerr := s.assetHandler.Store.ReserveEmployeeInvite(a.InviteToken, true)
	switch {
	case rerr == nil:
	case errors.Is(rerr, asset.ErrInviteExhausted):
		return SignerAccepted{}, fmt.Errorf("%w: signer invite already used", ErrInviteNotRedeemable)
	case errors.Is(rerr, asset.ErrInviteNotFound), errors.Is(rerr, asset.ErrInviteExpired):
		return SignerAccepted{}, fmt.Errorf("%w: invalid signer invite", ErrInviteNotRedeemable)
	default:
		return SignerAccepted{}, fmt.Errorf("the invite could not be redeemed: %w", rerr)
	}
	accepted, err := s.acceptFoundingSigner(a, founding, inv.SiteAID)
	if err != nil {
		_ = s.assetHandler.Store.ReleaseEmployeeInvite(a.InviteToken)
		return SignerAccepted{}, err
	}
	return accepted, nil
}

// aFoundingRedeemNamesOneIdentity refuses a founding redeem whose redeeming
// identity is not also the identity named to claim the black box: at a
// founding they are one, the identity the black box is issued to.
func aFoundingRedeemNamesOneIdentity(a SignerAcceptance) error {
	if a.MachineOwnerAID == "" || a.MachineOwnerAID != a.PairwiseAID {
		return fmt.Errorf("a redeem of an invite to found an organisation is made as the identity " +
			"its black box will be issued to, so machine_owner_aid is required and is pairwise_aid")
	}
	return nil
}

// theFounderAsksAgain decides whether a founding redeem made once an owner is
// sealed is the founder's own, made again because the answer was lost: it
// names the identity and the key already sealed, and proves them, and agrees
// at the invite it names, as the first did. Such a redeem is answered as the
// first was, and records only a backup key the first could not keep
// (theFoundersBackupKeyIsRecorded). Sealing is once, so the owner sealed is
// the founder.
//
// It returns nil for the founder. A redeem naming another identifier or key
// is refused as ErrAnOwnerIsSealed (409). One naming the sealed identifier and
// key that does not prove them, or whose vouch does not hold, is refused as
// ErrRedeemNotProven (403) with the reason, so a founder whose retry fails is
// told why.
func (s *CoreServer) theFounderAsksAgain(a SignerAcceptance) error {
	sealed, err := s.sealedOwnerAuthority()
	if err != nil || sealed == nil || sealed.AID != a.PairwiseAID || sealed.PublicKey != a.PublicKey {
		return fmt.Errorf("%w: this organisation's founding owner has agreed already", ErrAnOwnerIsSealed)
	}
	if err := s.verifyTheRedeemerHoldsTheIdentity(a, true); err != nil {
		return fmt.Errorf("%w: %v", ErrRedeemNotProven, err)
	}
	if err := verifyTheFoundingVouch(a, s.theNameThisOrganisationInvitesUnder()); err != nil {
		return fmt.Errorf("%w: %v", ErrRedeemNotProven, err)
	}
	return nil
}

func (s *CoreServer) acceptFoundingSigner(a SignerAcceptance, founding bool, orgAID string) (SignerAccepted, error) {
	// PROVEN FIRST, before anything is recorded or sealed, on every path below:
	// founding and an ownership ceremony alike record the key given here as the
	// key of the identity named here, so both need the two to be shown to belong
	// together.
	if err := s.verifyTheRedeemerHoldsTheIdentity(a, founding); err != nil {
		return SignerAccepted{}, fmt.Errorf("%w: %v", ErrRedeemNotProven, err)
	}
	// And at a founding, that the person agreed to found THIS organisation at
	// THIS invite: the vouch is checked here and never shows a name anywhere.
	if founding {
		if err := verifyTheFoundingVouch(a, s.theNameThisOrganisationInvitesUnder()); err != nil {
			return SignerAccepted{}, fmt.Errorf("%w: %v", ErrRedeemNotProven, err)
		}
	} else {
		// And at an organisation that exists, that the person agreed to own
		// THIS organisation at THIS invite. The organisation is the one the
		// invite's own record names, never one the request does: a machine
		// that would replace an organisation's own invites its owners, and
		// is not that organisation.
		if err := verifyTheOwnershipVouch(a, orgAID); err != nil {
			return SignerAccepted{}, anAgreementRefused{err}
		}
	}
	// The backup key and its owner bytes were checked before the invite was
	// spent (aRedeemGivesABackupKey). The organisation cannot check that the
	// bytes make the key (that needs the owner's root); they are covered by the
	// owner's signature over the redeem, and a wrong value harms only that
	// owner's own recovery, so the owner's word is enough here. Another owner's
	// bytes are refused when a ceremony's acceptance is recorded
	// (aBackupKeyIsAnothers).
	//
	// A founding is never a ceremony: there is no earlier owner to rotate from.
	if founding {
		if err := s.sealTheFirstOwner(a); err != nil {
			return SignerAccepted{}, err
		}
		// Not answered as done until the key is kept. The seal stands, and the
		// founder's next try at the same invite records it
		// (theFoundersBackupKeyIsRecorded).
		if err := s.recordTheFirstOwnersBackupKey(a); err != nil {
			return SignerAccepted{}, theBackupKeyWasNotKept(err)
		}
		return SignerAccepted{}, nil
	}
	// An invite that belongs to an ownership ceremony is collecting keys from
	// several people; the founding path below is for the FIRST owner, where
	// there is nothing yet to rotate from.
	// What a ceremony puts in the organisation's key state is the owner keys;
	// the seal that names the owner names the identifier.
	ceremony, complete, cerr := s.recordAcceptance(
		a.InviteToken, a.PairwiseAID, a.OwnerKey, a.OwnerNextKey, CeremonyExtras{
			NextPostQuantumDigest: a.OwnerNextPostQuantumDigest,
			Binding:               theBindingOf(a),
			backupKey:             theBackupKeyOf(a),
		})
	if cerr != nil {
		return SignerAccepted{}, fmt.Errorf("could not record your acceptance: %w", cerr)
	}
	if ceremony != nil {
		if complete {
			// The last acceptance is what applies it. Nobody has to remember to
			// come back and press a button, and there is no window in which
			// every owner has agreed and nothing has changed.
			s.completeCeremonyIfReady(ceremony)
		}
		return SignerAccepted{Ceremony: true, Outstanding: ceremony.Outstanding()}, nil
	}
	if err := s.sealTheFirstOwner(a); err != nil {
		return SignerAccepted{}, err
	}
	// Logged and not refused, unlike at a founding: a second try at this
	// invite is refused, because an owner is sealed, so an error here would
	// leave an owner on no roster.
	if err := s.recordTheFirstOwnersBackupKey(a); err != nil {
		log.Printf("[signer] WARNING: the owner was sealed and their backup key could not be recorded (%v): "+
			"this organisation writes no backup until an owner gives a key", err)
	}
	return SignerAccepted{}, nil
}

// sealTheFirstOwner seals the owner a names as the one this Identity Agent
// answers to.
func (s *CoreServer) sealTheFirstOwner(a SignerAcceptance) error {
	// SEALING IS ONCE. This is the FOUNDING path — the first owner, where there
	// is nothing yet to rotate from — and it is reached through a route declared
	// public, from a token carried in a link or a QR. So it must not be able to
	// replace an owner who already exists.
	//
	// It matters more than it did. The sealed record is one of the two things a
	// controller's authentication statement is checked against — a verified key
	// event log answers first, and this answers when it names the same identity
	// — so an unredeemed founding-signer token would otherwise be an
	// unauthenticated way to install the key that vouches for a controller's
	// score on this agent.
	//
	// ANYTHING ALREADY SEALED STOPS THIS, not merely a different identity.
	//
	// Comparing only the AID left the hole open: a pairwise owner AID is not a
	// secret — this handler returns it, and it sits on the roster — so a second
	// redeem naming the SAME identity with a DIFFERENT public key was accepted,
	// and the later key won. That is the whole of the attack, since what the
	// sealed record decides is which key may speak for this identity.
	//
	// A founding invite founds. An owner joining an identity that already has
	// one goes through the ownership ceremony above, which collects keys from
	// several people and is a different path.
	if existing, err := s.sealedOwnerAuthority(); err == nil && existing != nil &&
		existing.AID != "" {
		return fmt.Errorf(
			"%w: this Identity Agent already answers to an owner, so a founding invite cannot "+
				"seal another — an owner joins through an ownership ceremony", ErrAnOwnerIsSealed)
	}

	// AND THE PUBLISHED LOG DECIDES, not only the sealed file.
	//
	// Refusing on the sealed record alone turned one attack into another. On an
	// agent whose identity already anchors an owner but which has nothing
	// sealed, a token-holder could still write the record — it granted them
	// nothing once the vouching key started checking the anchor, but it took the
	// slot, and every later redeem including the real founder's was refused for
	// good. An attacker with one token could lock an organisation out of its own
	// founding.
	//
	// So the anchored owner is asked too, and a founding invite may only seal
	// the identity the inception already named.
	//
	// On a machine, an identity is founded only by the exchange, whose founding
	// lists the key of the owner it names and whose commit seals that owner
	// (ADR-087 Amendment 6, rule 11). So once a machine holds an identity, a
	// founding invite seals nobody: an owner it sealed would be one whose key
	// the founding does not list. Before then it may, and the exchange's
	// commit founds only for the owner it sealed.
	identity := s.thisIdentityAgentsIdentifier()
	if identity != "" && s.deviceKind() == devicekind.Machine {
		return fmt.Errorf(
			"%w: this machine's identity is founded, and its founding sealed the owner whose key it lists, "+
				"so a founding invite cannot seal another", ErrAnOwnerIsSealed)
	}
	if identity != "" {
		owners, aerr := s.ownersOfOwnIdentity(identity)
		if aerr != nil {
			// Not readable is not the same as absent, and treating it as absent
			// is exactly how the slot gets taken. A founding redeem is not
			// urgent; it can be retried when the log can be read.
			return fmt.Errorf(
				"this agent cannot read who its identity answers to, so it will not "+
					"seal an owner on a guess: %w", aerr)
		}
		if len(owners) > 0 && (len(owners) != 1 || owners[0] != a.PairwiseAID) {
			return fmt.Errorf(
				"%w: this identity already answers to %s, so a founding invite naming "+
					"%s cannot seal it", ErrAnOwnerIsSealed, strings.Join(owners, ", "), a.PairwiseAID)
		}
	}

	if err := s.SealOwnerAuthority(OwnerAuthority{
		AID:       a.PairwiseAID,
		PublicKey: a.PublicKey,
	}); err != nil {
		return fmt.Errorf("could not seal the owner: %w", err)
	}
	return nil
}
