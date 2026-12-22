package server

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/boundedread"
	"identity-agent-core/login"
	"identity-agent-core/secureenclave"

	keri "github.com/grapeid/keri-go"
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
	// CeremonyID names the ownership ceremony an invitation into one belongs
	// to, as the organisation signed it into the Ask.
	CeremonyID string `json:"ceremony_id,omitempty"`
	// SignerOOBI is the address the invite's signature was checked against.
	SignerOOBI string `json:"signer_oobi"`
}

// namesNoOrganisation is whether the Ask names no organisation at all: no
// identifier and no address for one, for the organisation or for the site the
// person relates to. Only such an Ask is an invitation to found an
// organisation that does not exist yet. An Ask that names any of them is
// verified as one that exists, and a failed verification is a refusal: it
// never falls back to the founding path.
// errAFoundingAskNamesNoName refuses an invitation to found an organisation
// that gives it no name: the person would agree to own nothing they could
// recognise, and the founding vouch names what they agreed to.
var errAFoundingAskNamesNoName = fmt.Errorf("an invitation to found an organization gives the organization's name, and this one gives none")

func (p signerPayload) namesNoOrganisation() bool {
	return p.OrgAID == "" && p.SiteAID == "" && p.OrgOOBI == "" && p.SiteOOBI == ""
}

func (addSignerAsk) Preview(s *CoreServer, ctx AskContext) (GenericPreview, error) {
	var p signerPayload
	if err := json.Unmarshal(ctx.AskBytes, &p); err != nil || checkInviteToken(p.InviteToken) != nil {
		return GenericPreview{}, fmt.Errorf("signer Ask missing a readable invite_token")
	}
	if p.namesNoOrganisation() && theNameShown(p.OrgName, "") == "" {
		return GenericPreview{}, errAFoundingAskNamesNoName
	}
	// An invite that names an organisation is that organisation's own asking.
	signedByTheOrganisation := false
	if !p.namesNoOrganisation() {
		var err error
		if signedByTheOrganisation, err = s.theInviteToOwnIsTheOrganisations(p, theSignerAddressVerified(ctx.AskBytes), ctx.Base); err != nil {
			return GenericPreview{}, err
		}
	}
	org := theNameShown(p.OrgName, p.OrgAID)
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
	if p.namesNoOrganisation() {
		// The truth on the screen: there is nothing yet to check the name
		// against, so the person is told it is the inviter's word.
		details = append(details, PreviewDetail{
			Label: "This organisation",
			Value: "Does not exist yet. It is created with you as its owner, and its name and picture are what the inviter says they will be",
		})
	}
	if !p.namesNoOrganisation() {
		if row, unproved := s.whatNobodyChecked(p.OrgAID, p.OrgName); unproved {
			details = append(details, row)
		}
	}
	if !p.namesNoOrganisation() && !signedByTheOrganisation {
		// The truth on the screen: the organisation's own key did not ask, and
		// who did cannot be told from the invite.
		details = append(details, PreviewDetail{
			Label: "Who is asking",
			Value: "This is not signed with the organisation's own key, so it does not prove who is asking. It may be " +
				"a machine that would take the place of its own, or an earlier version of its Identity Agent. " +
				"Continue only if you or another owner started this. You are asked because you are already one of its owners",
		})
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
		CounterpartyAvatar: aPictureFromAnotherParty(p.OrgLogo, p.OrgAID),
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
	if err := json.Unmarshal(ctx.AskBytes, &p); err != nil || checkInviteToken(p.InviteToken) != nil {
		return nil, fmt.Errorf("signer Ask missing a readable invite_token")
	}
	// An invitation to found an organisation that does not exist yet. Nothing
	// here is made from the organisation's name or identifier: there is no
	// identifier, and a name is only the inviter's word.
	if p.namesNoOrganisation() && theNameShown(p.OrgName, "") == "" {
		return nil, errAFoundingAskNamesNoName
	}
	if p.namesNoOrganisation() {
		return s.redeemAFoundingInvite(ctx, p)
	}
	// Checked again here, before this device agrees to anything.
	signedByTheOrganisation, err := s.theInviteToOwnIsTheOrganisations(p, theSignerAddressVerified(ctx.AskBytes), ctx.Base)
	if err != nil {
		return nil, err
	}
	// 1) The organisation is verified first: its key log must check out, and
	//    the owners and owner keys below are read from it.
	party, perr := s.theVerifiedParty(p.SiteAID, p.SiteOOBI, p.OrgOOBI)
	if perr != nil {
		return nil, fmt.Errorf("the organization could not be verified, so this device did not agree to own it: %w", perr)
	}
	root, rerr := secureenclave.LoadRootSeed(s.DataDir)
	if rerr != nil {
		return nil, fmt.Errorf("no root seed on this device: %w", rerr)
	}
	defer zero(root)
	orgEvents, oerr := s.theOrganisationsEvents(p.SiteAID, p.SiteOOBI)
	if oerr != nil {
		return nil, fmt.Errorf("which of this person's owner keys comes next is read from the organization's key log: %w", oerr)
	}

	// 2) WHO AGREES: THE OWNER IDENTITY THE ORGANISATION'S LOG NAMES
	//    (ADR-030 Amendment 5). An owner key is made only for an identifier an organisation's
	//    key log names as an owner, never for this person's identifier with the
	//    organisation. An owner named now agrees as the owner identity of
	//    theirs the log names, and the organisation refuses any other for that
	//    owner's invite. A person brought in agrees as an owner identity minted
	//    now, which the rotation that brings them in will name: a machine is
	//    told which identity may claim it before it starts, so it has to exist
	//    before anybody asks for one, and its key is what the organisation's
	//    backups are sealed to for this owner.
	//    An invite the organisation did not sign is answered only as an owner
	//    this very reading of its log names: none is made for it.
	if !signedByTheOrganisation {
		if err := s.anOwnerIsNamedIn(orgEvents); err != nil {
			return nil, err
		}
	} else {
		// 3) Keep the organisation as a professional-tier contact, now that it
		//    is verified, at the address it signed for itself. One another
		//    machine invited for is not recorded at that machine's address.
		s.keepTheOrganisationAsAContact(p.OrgAID, p.OrgOOBI)
	}
	ownerAID, oobi, err := s.theOwnerIdentityToAgreeAs(orgEvents)
	if err != nil {
		return nil, err
	}
	key, ownerKEL, err := s.ownerIdentityProof(ownerAID)
	if err != nil {
		return nil, fmt.Errorf("the key log the organisation checks this redeem against: %w", err)
	}

	// 4) Sign the vouch: the owner identity's signature over the agreement to
	//    own this organisation at this invite (ownershipVouchText), which the
	//    organisation checks and keeps as proof a real person agreed. The name
	//    the roster will show for this owner is signed here too, so that a
	//    name read back later is one this person put their key to rather than
	//    one typed into the redeem request by whoever sent it.
	//    It is the name the redeem will give (sendSignerRedeem), which the
	//    organisation checks the vouch against.
	signedName := ""
	if fields, ferr := declaredDisclosure(4); ferr != nil {
		return nil, ferr
	} else if profile, perr := s.DataStore.GetProfile(); perr == nil {
		signedName = disclosureBody(fields, profile, nil)[discloseName]
	}
	vouchPayload := ownershipVouchText(ownerAID, p.OrgAID, p.InviteToken, signedName)
	vouchSig, sigErr := s.signAsOwnerIdentity(ownerAID, vouchPayload)
	if sigErr != nil {
		return nil, fmt.Errorf("sign vouch: %w", sigErr)
	}

	// The key this person will own the organisation with, and the pair it
	// commits to.
	//
	// WITHOUT THESE THE ORGANISATION REFUSES THE WHOLE REQUEST, and it is right
	// to: an organisation that recorded an owner whose signature it could not
	// check would have an owner in name only.
	//
	// They are owner keys (purpose 7 of the key derivation contract), made from
	// the owner identity the organisation's key log names, and NOT that
	// identity's own key. Which generation comes next is read from the
	// organisation's own key log, never from a counter here: an owner named now
	// reveals the generation the log committed to, a person brought in their
	// first. An ownership change is one rotation, so nothing after the next
	// pair is asked for.
	generation, gerr := ownerGenerationIn(root, ownerAID, orgEvents)
	if gerr != nil {
		return nil, gerr
	}
	ownerKey, okerr := ownerKeyAt(root, ownerAID, generation)
	if okerr != nil {
		return nil, okerr
	}
	defer zero(ownerKey)
	ownerNext, onerr := ownerKeyAt(root, ownerAID, generation+1)
	if onerr != nil {
		return nil, onerr
	}
	defer zero(ownerNext)
	commitNext, cerr := ownerCommitmentAt(root, ownerAID, generation+1)
	if cerr != nil {
		return nil, fmt.Errorf("derive the post-quantum commitments this owner makes: %w", cerr)
	}

	// What this organisation will seal its backups and its disk to, for this
	// owner: the key of the owner identity agreeing, so it opens this
	// organisation's backups and nothing else this owner has. Public halves
	// only: they lock things TO this owner and open nothing.
	keys, ownerBytes, kerr := s.ownerBackupSealPublicKeys(ownerAID)
	if kerr != nil || len(keys) == 0 {
		return nil, fmt.Errorf("this device could not derive the key %s's backups would be sealed to, "+
			"so that organisation could write no backup anybody could restore: %v", p.OrgAID, kerr)
	}

	// BIND THE OWNER KEYS TO THIS ORGANISATION, AT THE EVENT ITS NEXT CHANGE
	// STARTS FROM. Signed apart from the redeem, which names the invitation:
	// the organisation serves this statement to every other owner taking
	// part, whose devices check it before they sign. A person brought in
	// signs it as their owner identity, and it gives the code they compare
	// with the others (theComparisonCode). An owner named now signs it with
	// the key they reveal, the one the organisation's log committed to for
	// them: that is what says the new pair beside it is theirs.
	ownerKeyQB64 := iacrypto.VerkeyQB64(ownerKey.Public().(ed25519.PublicKey))
	ownerNextQB64 := iacrypto.VerkeyQB64(ownerNext.Public().(ed25519.PublicKey))
	nextDigest, err := iacrypto.NextKeyDigest(ownerNextQB64)
	if err != nil {
		return nil, fmt.Errorf("the digest of the next owner key: %w", err)
	}
	newest := theNewestEstablishmentOf(orgEvents)
	if newest == nil {
		return nil, fmt.Errorf("the organization's key log holds no establishment event, so there is nothing to bind the owner keys to")
	}
	statement, err := anOwnersBindingStatement{Organisation: newest.Identifier, PriorSAID: newest.SAID, PriorSN: newest.SN,
		OwnerAID: ownerAID, OwnerKey: ownerKeyQB64, OwnerNextDigest: nextDigest,
		OwnerNextPostQuantumDigest: commitNext.PostQuantum, Name: signedName, Ceremony: p.CeremonyID}.text()
	if err != nil {
		return nil, fmt.Errorf("the statement binding the owner keys: %w", err)
	}
	var statementSig string
	if d, derr := iacrypto.NextKeyDigest(ownerKeyQB64); derr == nil && slices.Contains(newest.NextDigest, d) {
		statementSig, err = login.SignString(string(statement), ownerKey.Seed())
	} else {
		statementSig, err = s.signAsOwnerIdentity(ownerAID, statement)
	}
	if err != nil {
		return nil, fmt.Errorf("sign the statement binding the owner keys: %w", err)
	}

	// PROVE THIS DEVICE HOLDS THE IDENTITY IT NAMES. The organisation refuses a
	// redeem without it, because the invite token alone is carried in a link
	// and the identifier an organisation's log names is public: anybody with
	// both could otherwise redeem first under that identifier with a key of
	// their own (a_founding_invite_is_redeemed_by_who_holds_the_key.go).
	// Signed over every field the organisation records, by the key the owner
	// identity's own log puts in force, and presented with that log.
	acceptance := SignerAcceptance{
		InviteToken: p.InviteToken,
		PairwiseAID: ownerAID,
		PublicKey:   key,
		OwnerKeys: OwnerKeys{
			OwnerKey:                   ownerKeyQB64,
			OwnerNextKey:               ownerNextQB64,
			OwnerNextPostQuantumDigest: commitNext.PostQuantum,
		},
		OwnerBinding:            string(statement),
		OwnerBindingSignature:   statementSig,
		VouchSig:                vouchSig,
		VouchPayload:            string(vouchPayload),
		BackupSealPublicKeyB64:  keys[0],
		BackupSealOwnerBytesB64: ownerBytes[0],
		OOBI:                    oobi,
		MachineOwnerAID:         ownerAID,
	}
	answer, err := s.sendSignerRedeem(ctx, acceptance, ownerKEL,
		func(text string) (string, error) { return s.signAsOwnerIdentity(ownerAID, []byte(text)) },
		// The owner key signs the same text: "I belong with this identifier, at
		// this invite". The identifier's signature says the owner keys are its;
		// this says the owner key agrees. Each side is proved.
		func(text string) (string, error) { return login.SignString(text, ownerKey.Seed()) })
	if err != nil {
		return nil, err
	}

	// An organisation that answers "accepted" has put this owner into an
	// ownership ceremony, which is not over until the owners' devices have
	// signed: the person is taken on to that, not to claiming a machine.
	inCeremony := redeemAnswerStatus(answer) == "accepted"
	// Remembered so the inviting Identity Agent can be asked, as this owner
	// identity, for anything it publishes for this invite (see
	// handleWhatTheInvitingAppPublished), and so the rotation is signed as it.
	redeemed := redeemedInvite{
		base: ctx.Base, siteAID: p.SiteAID, siteOOBI: p.SiteOOBI, party: party.Identifier(),
		publishedPath: publishedPathFrom(answer), ceremony: inCeremony, redeemer: ownerAID, ceremonyID: p.CeremonyID,
	}
	s.redeemedInvites.remember(p.InviteToken, redeemed)
	if inCeremony {
		// The change goes on for as long as people take to sign it, and the
		// signature comes after this Identity Agent may have restarted: without
		// the invite this phone could never sign it.
		if err := s.keepCeremonyInvite(p.InviteToken, redeemed); err != nil {
			log.Printf("[sign_org] could not keep the ownership change on disk, so a restart of this Identity Agent "+
				"before it is finished would leave this phone unable to sign it: %v", err)
		}
	}

	org := theNameShown(p.OrgName, p.OrgAID)
	return map[string]interface{}{
		"ok":           true,
		"invite_token": p.InviteToken,
		// The inviting app, and the identity minted for a machine at this redeem,
		// so the caller can act on what the app later publishes.
		"invited_by":        strings.TrimRight(ctx.Base, "/"),
		"machine_owner_aid": ownerAID,
		"employer":          org,
		"ceremony":          inCeremony,
		"role":              "Super Admin",
		// The owner identity this device agreed as: the one the
		// organisation's log names, and which signs its rotations.
		"owner_aid": ownerAID,
		// The code this person compares with each owner already named, over
		// a call or in person, so their devices know the identity they sign
		// in is this person's and not one the organisation made. Shown until
		// the change is made.
		"comparison_code": theComparisonCode(statement),
		"pairwise_aid":    ownerAID,
		"status":          "active", // the signer is active immediately
	}, nil
}

// redeemAFoundingInvite agrees to found an organisation that does not exist
// yet, as the identity the black box will be issued to.
//
// WHY THAT IDENTITY. There is no organisation to make an identifier with: it
// has no identifier and no key log, and its name is the inviter's word. What
// does exist is the relationship this person is starting with whoever
// provides the black box the organisation will run on, which is told before
// the machine starts which identity may claim it. So the person agrees as that
// identity: one this device mints for this invite alone, from its own root
// seed, founded with a witness that receipts it and kept for good (it is who
// the provider keeps as its customer for the machine). It is sent as both
// pairwise_aid and machine_owner_aid.
//
// The owner identity named in the founding is a different one, minted when the
// machine is claimed (the identity the black box is issued to signs for it,
// and it signs back). The organisation's own log names that one, so the
// provider cannot find its customer in the organisation's public founding
// event.
//
// NO OWNER KEY IS MADE HERE. An owner key is made from the identifier an
// organisation's key log names its owner by, and that does not exist yet.
func (s *CoreServer) redeemAFoundingInvite(ctx AskContext, p signerPayload) (map[string]interface{}, error) {
	// The same identity for every try at this invite, and never another
	// invite's: remembered before anything is sent, so a redeem whose answer
	// was lost is sent again as the identity the desk may already hold.
	issuedTo, oobi, err := s.foundingRedeemers.recallOrMint(ctx.Base, p.InviteToken, func() (string, string, error) {
		return s.mintAnIdentityToClaimAMachineWith(machineKindOrganisation)
	})
	if err != nil {
		return nil, fmt.Errorf("this device could not mint the identity the organization's black box would be issued to, "+
			"so it could hand over no key to restore that organization's backups with: %w", err)
	}
	key, kel, err := s.ownerIdentityProof(issuedTo)
	if err != nil {
		return nil, fmt.Errorf("the key log the organization checks this redeem against: %w", err)
	}
	// What the organisation will seal its backups and its disk to: the key of
	// the identity the black box is issued to, with its 32 bytes, so the
	// recovery words and a backup find it again.
	keys, ownerBytes, kerr := s.ownerBackupSealPublicKeys(issuedTo)
	if kerr != nil || len(keys) == 0 {
		return nil, fmt.Errorf("this device could not derive the key the organization's backups would be sealed to, "+
			"so it could write no backup anybody could restore: %v", kerr)
	}
	fields, ferr := declaredDisclosure(4)
	if ferr != nil {
		return nil, ferr
	}
	profile, _ := s.DataStore.GetProfile()
	// The person agrees to found an organisation OF THIS NAME, at THIS invite,
	// and signs it: the desk refuses a vouch that names another invite, another
	// signer or another name than its own.
	vouchPayload := foundingVouchText(issuedTo, p.InviteToken, p.OrgName, disclosureBody(fields, profile, nil)[discloseName])
	vouchSig, err := s.signAsOwnerIdentity(issuedTo, vouchPayload)
	if err != nil {
		return nil, fmt.Errorf("sign the agreement to found the organization: %w", err)
	}
	acceptance := SignerAcceptance{
		InviteToken:             p.InviteToken,
		PairwiseAID:             issuedTo,
		PublicKey:               key,
		VouchSig:                vouchSig,
		VouchPayload:            string(vouchPayload),
		BackupSealPublicKeyB64:  keys[0],
		BackupSealOwnerBytesB64: ownerBytes[0],
		OOBI:                    oobi,
		MachineOwnerAID:         issuedTo,
	}
	answer, err := s.sendSignerRedeem(ctx, acceptance, kel,
		func(text string) (string, error) { return s.signAsOwnerIdentity(issuedTo, []byte(text)) }, nil)
	if err != nil {
		return nil, err
	}
	// A founding is never an ownership ceremony: there is no earlier owner to
	// rotate from. An answer that says otherwise is not taken up.
	if redeemAnswerStatus(answer) == "accepted" {
		log.Printf("[sign_org] the inviting Identity Agent answered a founding redeem as an ownership ceremony; no ceremony is recorded")
	}
	s.redeemedInvites.remember(p.InviteToken, redeemedInvite{
		base: ctx.Base, publishedPath: publishedPathFrom(answer), redeemer: issuedTo,
	})
	return map[string]interface{}{
		"ok":                true,
		"invite_token":      p.InviteToken,
		"invited_by":        strings.TrimRight(ctx.Base, "/"),
		"machine_owner_aid": issuedTo,
		"employer":          p.OrgName,
		"ceremony":          false,
		"role":              "Super Admin",
		"pairwise_aid":      issuedTo,
		"status":            "active",
	}, nil
}

// theOwnerIdentityToAgreeAs is the owner identity this device agrees to own the
// organisation whose verified log is events as, with its introduction: the one
// of this device's owner identities the log names as an owner now, or, where it
// names none of them, one minted now for a person brought in.
func (s *CoreServer) theOwnerIdentityToAgreeAs(events []*keri.Event) (aid, oobi string, err error) {
	named, err := s.theOwnerIdentityNamedIn(events)
	if err != nil {
		return "", "", fmt.Errorf("the organisation's owners cannot be read from its key log: %w", err)
	}
	if named != "" {
		oobi := ""
		if s.EndpointService != nil {
			oobi = s.EndpointService.CurrentURL() + "/public/oobi/" + named
		}
		return named, oobi, nil
	}
	aid, oobi, err = s.mintAnIdentityToClaimAMachineWith(machineKindOrganisation)
	if err != nil {
		return "", "", fmt.Errorf("this device could not mint the identity it would own the organization as, "+
			"so it could hand over no key to restore that organization's backups with: %w", err)
	}
	return aid, oobi, nil
}

// sendSignerRedeem signs a redeem and posts it to the Identity Agent that
// issued the invite, and returns its answer. Both kinds of redeem are sent by it, so they carry
// the same fields and the same disclosure.
//
// sign makes the redeeming identity's signature over the redeem text;
// signAsOwnerKey, where an owner key is given, the owner key's own.
func (s *CoreServer) sendSignerRedeem(ctx AskContext, a SignerAcceptance, kel []map[string]interface{},
	sign, signAsOwnerKey func(text string) (string, error)) ([]byte, error) {
	// Exactly the profile fields this action declares — the same ones the
	// consent screen listed.
	fields, ferr := declaredDisclosure(4)
	if ferr != nil {
		return nil, ferr
	}
	profile, _ := s.DataStore.GetProfile()
	fieldsSent := disclosureBody(fields, profile, map[string]string{
		"pairwise_aid":      a.PairwiseAID,
		"machine_owner_aid": a.MachineOwnerAID,
		"oobi":              a.OOBI,
		"vouch_sig":         a.VouchSig,
		"vouch_payload":     a.VouchPayload,
		"public_key":        a.PublicKey,
		// The owner keys, public halves and digests only: they lock nothing
		// open, and are useless to anyone who does not hold the phrase.
		"owner_key":                            a.OwnerKey,
		"owner_next_key":                       a.OwnerNextKey,
		"owner_next_post_quantum_digest":       a.OwnerNextPostQuantumDigest,
		"owner_after_next_key":                 a.OwnerAfterNextKey,
		"owner_after_next_post_quantum_digest": a.OwnerAfterNextPostQuantumDigest,
		"backup_seal_public_key_b64":           a.BackupSealPublicKeyB64,
		"backup_seal_owner_bytes_b64":          a.BackupSealOwnerBytesB64,
	})
	// The name is whatever the disclosure put in the request (nothing, when
	// the action does not declare it), so it is read back from there: what is
	// signed has to be exactly what is sent.
	a.Name = fieldsSent["name"]
	signed := string(SignerRedeemSigningInput(a))
	ownerSig, err := sign(signed)
	if err != nil {
		return nil, fmt.Errorf("sign the redeem: %w", err)
	}
	fieldsSent["owner_signature"] = ownerSig
	fieldsSent["owner_key_signature"] = ""
	if signAsOwnerKey != nil {
		if fieldsSent["owner_key_signature"], err = signAsOwnerKey(signed); err != nil {
			return nil, fmt.Errorf("sign the redeem with the owner key: %w", err)
		}
	}
	redeem := make(map[string]interface{}, len(fieldsSent)+1)
	for k, v := range fieldsSent {
		redeem[k] = v
	}
	redeem["owner_kel"] = kel
	if a.OwnerBinding != "" {
		redeem["owner_binding"], redeem["owner_binding_signature"] = a.OwnerBinding, a.OwnerBindingSignature
	}
	body, _ := json.Marshal(redeem)
	redeemURL := strings.TrimRight(ctx.Base, "/") + "/api/signer/invites/" + a.InviteToken + "/redeem"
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
	answer, err := boundedread.All(resp.Body, 4<<10)
	if err != nil {
		return nil, fmt.Errorf("the organization's answer: %w", err)
	}
	return answer, nil
}

// redeemAnswerStatus is the status the inviting Identity Agent gave its answer
// to a redeem.
func redeemAnswerStatus(answer []byte) string {
	var said struct {
		Status string `json:"status"`
	}
	_ = json.Unmarshal(answer, &said)
	return said.Status
}

// foundingRedeemerBook remembers, for each founding invite, the identity this
// device agreed to it as.
//
// Held in memory only, one entry for each founding invite this device has
// scanned, which is a handful in its life. If this device restarts after the
// inviting core sealed its redeem and before the answer arrived, a new scan
// mints a new identity, and the inviting core, which answers to the first,
// refuses it with 409 at that invite and at any other: the organisation is set
// up again on that computer. ADR-030 Amendment 3 states this limit, and its
// fix: keep this book in the device's store.
type foundingRedeemerBook struct {
	mu sync.Mutex
	m  map[string]foundingRedeemer
}

type foundingRedeemer struct{ aid, oobi string }

// recallOrMint is the identity this device redeems the founding invite token,
// served at base, as: the one it used before, or a new one from mint, which is
// remembered before it is returned.
func (b *foundingRedeemerBook) recallOrMint(base, token string, mint func() (string, string, error)) (string, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := strings.TrimRight(base, "/") + "\n" + token
	if r, ok := b.m[key]; ok {
		return r.aid, r.oobi, nil
	}
	aid, oobi, err := mint()
	if err != nil {
		return "", "", err
	}
	if b.m == nil {
		b.m = map[string]foundingRedeemer{}
	}
	b.m[key] = foundingRedeemer{aid: aid, oobi: oobi}
	return aid, oobi, nil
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
