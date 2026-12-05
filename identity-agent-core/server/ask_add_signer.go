package server

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/boundedread"
	"identity-agent-core/login"
	"identity-agent-core/secureenclave"
)

// t = 4 -> sign_org. During organisation creation, an individual's PERSONAL Identity
// Agent scans the organisation's signer QR, signs a vouch over the org AID (the org's
// stored proof that a real person stands behind it), and becomes the org's FIRST
// employee with the super-admin role. There is no delegated inception — the org
// controls its own keys; the signer merely attests. Unlike add_employee (t=3),
// the signer is ACTIVE immediately (they're the founder — no one above them to
// approve) and provides the vouch signature.
type addSignerAsk struct{}

func (addSignerAsk) Action() string { return "sign_org" }

type signerPayload struct {
	OrgName     string `json:"org_name"`
	OrgAID      string `json:"org_aid"`
	OrgOOBI     string `json:"org_oobi"`
	SiteAID     string `json:"site_aid"` // the org identity the signer relates to (root during onboarding)
	SiteOOBI    string `json:"site_oobi"`
	InviteToken string `json:"invite_token"`
	// OrgLogo is the organisation's picture as a data URL, so the signer sees the
	// real business rather than a stand-in. It rides here in the Ask body, which
	// is fetched over the tunnel, and never in the scanned code.
	OrgLogo string `json:"org_logo,omitempty"`
}

func (addSignerAsk) Preview(s *CoreServer, ctx AskContext) (GenericPreview, error) {
	var p signerPayload
	if err := json.Unmarshal(ctx.AskBytes, &p); err != nil || p.InviteToken == "" {
		return GenericPreview{}, fmt.Errorf("signer Ask missing invite_token")
	}
	org := p.OrgName
	if org == "" {
		org = p.OrgAID
	}
	fields, ferr := declaredDisclosure(4)
	if ferr != nil {
		return GenericPreview{}, ferr
	}
	profile, _ := s.DataStore.GetProfile()
	details := []PreviewDetail{
		// No "Organization" row — the identity cell right below shows the org's
		// name and logo, so repeating it here is clutter.
		{Label: "What you become", Value: "Its owner"},
		{Label: "Can this change later", Value: "An owner is named when it's created; you can add more owners after"},
	}
	details = append(details, disclosureRows(fields, profile)...)
	return GenericPreview{
		// No org name in the title — the identity cell right below shows the
		// org's name and logo, so repeating it here is clutter.
		T: 4, Action: "sign_org", Title: "Declare you're the owner",
		Subtitle:     "Sign with your phone to become its owner. You can add more owners later.",
		Counterparty: p.OrgAID,
		// The counterparty is the organisation, named and pictured, so the signer
		// sees the real business rather than a stand-in. The logo came over the
		// tunnel in the Ask body, not the scanned code.
		CounterpartyName:   org,
		CounterpartyAvatar: p.OrgLogo,
		Details:            details,
		Warning: "You're confirming a real person — you — owns " + org + ". " +
			disclosureSummary(fields),
	}, nil
}

func (addSignerAsk) Execute(s *CoreServer, ctx AskContext, d ScanDecision) (map[string]interface{}, error) {
	if !d.Approved {
		return map[string]interface{}{"ok": true, "declined": true}, nil
	}
	var p signerPayload
	if err := json.Unmarshal(ctx.AskBytes, &p); err != nil || p.InviteToken == "" {
		return nil, fmt.Errorf("signer Ask missing invite_token")
	}
	if s.loginHandler == nil {
		return nil, fmt.Errorf("signer_org requires the login engine to derive the organisation relationship")
	}

	// 1) Establish the org as a professional-tier contact (hardwired, no ceremony).
	if p.OrgOOBI != "" {
		if contact, _, cerr := s.EnsureKeriContact(p.OrgOOBI); cerr == nil && contact != nil {
			if tierRank("professional") > tierRank(contact.ContactCategory) {
				contact.ContactCategory = "professional"
				_ = s.DataStore.SaveContact(*contact)
			}
		}
	}

	// 2) Derive our stable pairwise AID for the org.
	//    The organisation is verified first: its key log must derive the
	//    identifier the key is made from (the key derivation contract, purpose 2).
	party, perr := s.theVerifiedParty(p.SiteAID, p.SiteOOBI, p.OrgOOBI)
	if perr != nil {
		return nil, fmt.Errorf("the organization could not be verified, so no identifier was made for it: %w", perr)
	}
	rel, rerr := s.loginHandler.GetOrCreateRelationship(party, &login.ChallengeBundle{SiteAID: p.SiteAID, SiteOOBI: p.SiteOOBI})
	if rerr != nil || rel == nil || rel.PairwiseAID == "" {
		return nil, fmt.Errorf("derive org relationship: %w", rerr)
	}

	// 3) Sign the vouch: our signature over {signer_aid, org_aid} with the pairwise
	//    key — the org stores this as proof a real person signered it.
	seed, serr := s.loginHandler.RelationshipSeed(rel)
	if serr != nil {
		return nil, fmt.Errorf("load relationship seed: %w", serr)
	}
	// The name the roster will show for this owner is signed here too, so that
	// a name read back later is one this person put their key to rather than
	// one typed into the redeem request by whoever sent it.
	signedName := ""
	if profile, perr := s.DataStore.GetProfile(); perr == nil {
		signedName = disclosureValue(profile, discloseName)
	}
	vouchPayload, _ := json.Marshal(map[string]string{
		"v": "VOUCH1", "action": "sign_org",
		"signer_aid": rel.PairwiseAID, "org_aid": p.OrgAID,
		"name": signedName,
	})
	vouchSig, sigErr := login.SignAsk(vouchPayload, seed)
	if sigErr != nil {
		return nil, fmt.Errorf("sign vouch: %w", sigErr)
	}

	// 4) Redeem at the org: hand over our AID, OOBI, the vouch, and exactly the
	//    profile fields this action declares — the same ones the consent screen
	//    listed. The org verifies + stores the vouch and makes us an active
	//    super-admin employee.
	fields, ferr := declaredDisclosure(4)
	if ferr != nil {
		return nil, ferr
	}
	profile, _ := s.DataStore.GetProfile()
	// The key this person will own the organisation with, and the ones it
	// commits to.
	//
	// WITHOUT THESE THE ORGANISATION REFUSES THE WHOLE REQUEST, and it is right
	// to: an organisation that recorded an owner whose signature it could not
	// check would have an owner in name only.
	//
	// They are owner keys (purpose 7 of the key derivation contract), made from
	// this person's identifier with the organisation, and NOT that
	// identifier's own key: the key in an organisation's list of keys is never
	// the one that signs this person's sign-ins, vouch and statements. Which
	// generation comes next is read from the organisation's own key log, never
	// from a counter here, so an owner who has been through any number of
	// ownership changes signs the next one with the right key.
	root, rerr := secureenclave.LoadRootSeed(s.DataDir)
	if rerr != nil {
		return nil, fmt.Errorf("no root seed on this device: %w", rerr)
	}
	defer zero(root)
	orgEvents, oerr := s.theOrganisationsEvents(p.SiteAID, p.SiteOOBI)
	if oerr != nil {
		return nil, fmt.Errorf("which of this person's owner keys comes next is read from the organization's key log: %w", oerr)
	}
	generation, gerr := ownerGenerationIn(root, rel.PairwiseAID, orgEvents)
	if gerr != nil {
		return nil, gerr
	}
	ownerKey, okerr := ownerKeyAt(root, rel.PairwiseAID, generation)
	if okerr != nil {
		return nil, okerr
	}
	defer zero(ownerKey)
	ownerNext, onerr := ownerKeyAt(root, rel.PairwiseAID, generation+1)
	if onerr != nil {
		return nil, onerr
	}
	defer zero(ownerNext)
	commitNext, cerr := ownerCommitmentAt(root, rel.PairwiseAID, generation+1)
	if cerr != nil {
		return nil, fmt.Errorf("derive the post-quantum commitments this owner makes: %w", cerr)
	}
	// The key after that, which a hand-over's second rotation commits to,
	// so that rotation is fully known before anybody signs it. Asked for only
	// while a hand-over takes two rotations.
	ownerAfterNext, oaerr := ownerKeyAt(root, rel.PairwiseAID, generation+2)
	if oaerr != nil {
		return nil, oaerr
	}
	defer zero(ownerAfterNext)
	commitAfterNext, caerr := ownerCommitmentAt(root, rel.PairwiseAID, generation+2)
	if caerr != nil {
		return nil, caerr
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)

	// The identity this person will claim a machine with, minted now.
	//
	// A machine is told which identity may claim it BEFORE it starts, so that
	// identity has to exist before anybody asks for a machine. This is the
	// earliest moment this device is in the conversation at all, and minting it
	// later -- at the moment of claiming -- produced a second, different
	// identity that the machine had never been told to expect, so it refused
	// its own owner and nothing about the flow could recover.
	//
	// Required, with the recovery key derived from it below: an organisation
	// whose owner hands it no recovery key writes backups nobody can restore,
	// and on rented hardware has no way back into its own disk. Both come
	// before the redeem is sent, so a failure here leaves the invite unspent
	// and the person can try again.
	machineOwnerAID, _, merr := s.mintAnIdentityToClaimAMachineWith(machineKindOrganisation)
	if merr != nil {
		return nil, fmt.Errorf("this device could not mint the identity it would own %s's machine with, "+
			"so it could hand over no key to restore that organisation's backups with: %w", p.OrgAID, merr)
	}

	// What this organisation will seal its backups and its disk to.
	//
	// Derived here because this is the only moment the owner is present. An
	// organisation holds its own signing seed and the founder never sees it —
	// there is no phrase to write down — so an archive only the owner can open
	// is the one way an organisation survives losing the machine it runs on.
	// On rented hardware it is also the owner's only way back into an encrypted
	// disk whose other key moves with the software's measurement.
	//
	// It is the key for the owner identity minted just above, so it opens this
	// organisation's backups and nothing else this owner has. Public halves
	// only: they lock things TO this owner and open nothing.
	keys, ownerBytes, kerr := s.ownerBackupSealPublicKeys(machineOwnerAID)
	if kerr != nil || len(keys) == 0 {
		return nil, fmt.Errorf("this device could not derive the key %s's backups would be sealed to, "+
			"so that organisation could write no backup anybody could restore: %v", p.OrgAID, kerr)
	}
	sealKey, sealOwnerBytes := keys[0], ""
	if len(ownerBytes) > 0 {
		sealOwnerBytes = ownerBytes[0]
	}

	// PROVE THIS DEVICE HOLDS THE IDENTITY IT NAMES. The organisation refuses a
	// redeem without it, because the invite token alone is carried in a link
	// and the identifier an organisation's inception names is public: anybody
	// with both could otherwise redeem first under that identifier with a key
	// of their own (a_founding_invite_is_redeemed_by_who_holds_the_key.go).
	// Signed over every field the organisation records, by the key the
	// relationship's own log puts in force, and presented with that log.
	acceptance := SignerAcceptance{
		InviteToken: p.InviteToken,
		PairwiseAID: rel.PairwiseAID,
		PublicKey:   iacrypto.VerkeyQB64(pub),
		OwnerKeys: OwnerKeys{
			OwnerKey:                        iacrypto.VerkeyQB64(ownerKey.Public().(ed25519.PublicKey)),
			OwnerNextKey:                    iacrypto.VerkeyQB64(ownerNext.Public().(ed25519.PublicKey)),
			OwnerNextPostQuantumDigest:      commitNext.PostQuantum,
			OwnerAfterNextKey:               iacrypto.VerkeyQB64(ownerAfterNext.Public().(ed25519.PublicKey)),
			OwnerAfterNextPostQuantumDigest: commitAfterNext.PostQuantum,
		},
		VouchSig:                vouchSig,
		VouchPayload:            string(vouchPayload),
		BackupSealPublicKeyB64:  sealKey,
		BackupSealOwnerBytesB64: sealOwnerBytes,
		OOBI:                    rel.RelayOOBI,
		MachineOwnerAID:         machineOwnerAID,
	}
	fieldsSent := disclosureBody(fields, profile, map[string]string{
		"pairwise_aid":      acceptance.PairwiseAID,
		"machine_owner_aid": acceptance.MachineOwnerAID,
		"oobi":              acceptance.OOBI,
		"vouch_sig":         acceptance.VouchSig,
		"vouch_payload":     acceptance.VouchPayload,
		"public_key":        acceptance.PublicKey,
		// The owner keys, public halves and digests only: they lock nothing
		// open, and are useless to anyone who does not hold the phrase.
		"owner_key":                            acceptance.OwnerKey,
		"owner_next_key":                       acceptance.OwnerNextKey,
		"owner_next_post_quantum_digest":       acceptance.OwnerNextPostQuantumDigest,
		"owner_after_next_key":                 acceptance.OwnerAfterNextKey,
		"owner_after_next_post_quantum_digest": acceptance.OwnerAfterNextPostQuantumDigest,
		"backup_seal_public_key_b64":           acceptance.BackupSealPublicKeyB64,
		"backup_seal_owner_bytes_b64":          acceptance.BackupSealOwnerBytesB64,
	})
	// The name is whatever the disclosure put in the request (nothing, when
	// the action does not declare it), so it is read back from there: what is
	// signed has to be exactly what is sent.
	acceptance.Name = fieldsSent["name"]
	signed := string(SignerRedeemSigningInput(acceptance))
	ownerSig, err := login.SignString(signed, seed)
	if err != nil {
		return nil, fmt.Errorf("sign the redeem: %w", err)
	}
	// The owner key signs the same text: "I belong with this identifier, at
	// this invite". The identifier's signature says the owner keys are its;
	// this says the owner key agrees. Each side is proved.
	ownerKeySig, err := login.SignString(signed, ownerKey.Seed())
	if err != nil {
		return nil, fmt.Errorf("sign the redeem with the owner key: %w", err)
	}
	ownerKEL, err := s.relationshipKeyLogRecords(rel, seed)
	if err != nil {
		return nil, fmt.Errorf("the key log the organisation checks this redeem against: %w", err)
	}
	fieldsSent["owner_signature"] = ownerSig
	fieldsSent["owner_key_signature"] = ownerKeySig
	redeem := make(map[string]interface{}, len(fieldsSent)+1)
	for k, v := range fieldsSent {
		redeem[k] = v
	}
	redeem["owner_kel"] = ownerKEL
	body, _ := json.Marshal(redeem)
	redeemURL := strings.TrimRight(ctx.Base, "/") + "/api/signer/invites/" + p.InviteToken + "/redeem"
	resp, err := siteClient(15*time.Second, redeemURL).Post(redeemURL, "application/json", strings.NewReader(string(body)))
	if err != nil {
		return nil, fmt.Errorf("redeem signer invite: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		// Carry the org's explanation through (e.g. "signer invite already
		// used") so the person sees a real reason, not a status code.
		reason := strings.TrimSpace(boundedread.Snippet(resp.Body))
		if reason == "" {
			reason = fmt.Sprintf("status %d", resp.StatusCode)
		}
		return nil, fmt.Errorf("the organization declined: %s", reason)
	}

	// Remembered so the inviting app can be asked, under this same key, for
	// anything it publishes for this invite -- see handleWhatTheInvitingAppPublished.
	answer, err := boundedread.All(resp.Body, 4<<10)
	if err != nil {
		return nil, fmt.Errorf("the organization's answer: %w", err)
	}
	// An organisation that answers "accepted" has put this owner into an
	// ownership ceremony, which is not over until every owner's device has
	// signed: the person is taken on to that, not to claiming a machine.
	var said struct {
		Status string `json:"status"`
	}
	_ = json.Unmarshal(answer, &said)
	inCeremony := said.Status == "accepted"
	// An organisation now holds this person's owner key, made from this
	// relationship's identifier, so the relationship is not forgotten while it does.
	rel.Owner = true
	if err := s.loginHandler.Store.Put(*rel); err != nil {
		log.Printf("[sign_org] the relationship with %s could not be marked as holding an owner key: %v", p.SiteAID, err)
	}
	redeemed := redeemedInvite{
		base: ctx.Base, siteAID: p.SiteAID, siteOOBI: p.SiteOOBI, party: party.Identifier(),
		publishedPath: publishedPathFrom(answer), ceremony: inCeremony, ownerGeneration: generation,
	}
	s.redeemedInvites.remember(p.InviteToken, redeemed)
	if inCeremony {
		// The change goes on for as long as people take to sign it, and the second
		// signature of a hand-over comes after this Identity Agent may have restarted:
		// without the invite this phone could never sign it, and the first
		// rotation is already in the log.
		if err := s.keepCeremonyInvite(p.InviteToken, redeemed); err != nil {
			log.Printf("[sign_org] could not keep the ownership change on disk, so a restart of this Identity Agent "+
				"before it is finished would leave this phone unable to sign it: %v", err)
		}
	}

	org := p.OrgName
	if org == "" {
		org = p.OrgAID
	}
	return map[string]interface{}{
		"ok":           true,
		"invite_token": p.InviteToken,
		// The inviting app, and the identity minted for a machine at this redeem,
		// so the caller can act on what the app later publishes.
		"invited_by":        strings.TrimRight(ctx.Base, "/"),
		"machine_owner_aid": machineOwnerAID,
		"employer":          org,
		"ceremony":          inCeremony,
		"role":              "Super Admin",
		"pairwise_aid":      rel.PairwiseAID,
		"status":            "active", // the signer is active immediately
	}, nil
}

// relationshipKeyLogRecords is a relationship identity's key log in the form a
// key log is presented in a request (owner_kel): each event's canonical bytes
// and the signature over them.
//
// Built by the login engine, the one place a relationship's log is made, so a
// redeem presents the same log a sign-in does.
func (s *CoreServer) relationshipKeyLogRecords(rel *login.SiteRelationship, seed []byte) ([]map[string]interface{}, error) {
	encoded, err := s.loginHandler.RelationshipKeyLog(rel, seed)
	if err != nil {
		return nil, err
	}
	kl, err := login.DecodeKeyLog(encoded)
	if err != nil {
		return nil, err
	}
	if len(kl.RawEventsB64) != len(kl.CesrSignatures) {
		return nil, fmt.Errorf("the key log of %s has %d events and %d signatures",
			rel.PairwiseAID, len(kl.RawEventsB64), len(kl.CesrSignatures))
	}
	out := make([]map[string]interface{}, 0, len(kl.RawEventsB64))
	for i, raw := range kl.RawEventsB64 {
		out = append(out, map[string]interface{}{
			"raw_bytes_b64":  raw,
			"cesr_signature": kl.CesrSignatures[i],
		})
	}
	return out, nil
}
