package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"identity-agent-core/enrolsecret"
	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
	"identity-agent-core/witness"

	keri "github.com/grapeid/keri-go"
)

// AN INVITE IS SIGNED BY THE ORGANISATION IT NAMES, AND AN AGREEMENT TO OWN
// NAMES ITS INVITE.
//
// Two parties meet at an invite to be employed by, or to own, an organisation
// that exists: the organisation asking and the person answering. Each proves
// its half (ADR-030 Amendment 7).
//
// THE ORGANISATION. The invite is signed by the key in force in the key log of
// the organisation it names, and signer_oobi is that organisation's own
// address. The base layer checks the signature against the key the log at
// signer_oobi establishes (verifyAskSignature), and theOrganisationAsks
// checks that the identifier and the address signed for are the very ones the
// invite names, and that it was served from there. A key of the inviter's own choosing therefore signs no invite
// in an organisation's name: the person is shown, and an identifier is made
// for, only an organisation whose own key asked. The one invite it need not
// sign is to a person its key log already names as an owner
// (theInviteToOwnIsTheOrganisations).
//
// THE PERSON. Their agreement to own (the vouch) names the invite it answers
// by the digest of its token, so one made at one invite is refused at another
// (verifyTheOwnershipVouch).
//
// An invite to found an organisation that has no identity yet names none, and
// has no organisation to sign it: it stays the inviter's word, the person is
// told so, and its vouch already names its invite (foundingVouchText).

// aPlainWord is the form an identifier and an invite's code have: letters,
// digits, "-" and "_". Both are put into addresses and compared as text, so
// neither may hold what an address reads as something else.
var aPlainWord = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// checkInviteToken refuses an invite whose code is absent, or is not one plain
// word: it becomes one part of the address the redeem is sent to.
func checkInviteToken(token string) error {
	if !aPlainWord.MatchString(token) {
		return fmt.Errorf("this invite carries no code to answer it with, or one that is not readable, so it is refused")
	}
	return nil
}

// theOrganisationAsks says whether the organisation an invite names signed it:
// orgAID and orgOOBI are the organisation the invite names, signerOOBI the
// address its signature was checked against, base where it was served.
//
// The signature was checked against the log of the identifier signerOOBI ends
// in (resolveSignerKey), so signed is that identifier being orgAID itself, at
// the organisation's own address.
//
// It refuses an invite that names no organisation, one whose org_aid is not an
// identifier, and one served from another place than the address it gives for
// its organisation's key log. What the person agrees to send is sent to where
// the invite was served (its redeem), and an inviting core serves both from
// the one address it is reached at.
func theOrganisationAsks(orgAID, orgOOBI, signerOOBI, base string) (signed bool, err error) {
	if orgAID == "" || orgOOBI == "" {
		return false, fmt.Errorf("this invite does not name the organization it is from, so it is refused")
	}
	if !aPlainWord.MatchString(orgAID) {
		return false, fmt.Errorf("this invite does not name its organization by an identifier, so it is refused")
	}
	served, signed := whereAnAskIsFrom(base, orgAID, orgOOBI, signerOOBI)
	if !served {
		return false, fmt.Errorf("this invite was not served from the address it gives for its organization, so it is refused")
	}
	return signed && identifierOfOOBI(signerOOBI) == orgAID, nil
}

// anEarlierVersionMadeIt is what a person can do where the organisation did
// send the invite they are refused.
const anEarlierVersionMadeIt = "If the organization did send it, its Identity Agent is an earlier version " +
	"or does not hold its key: ask for a new invite once that is put right"

// errNotSignedByItsOrganisation refuses an invite to be employed that another
// identifier signed.
var errNotSignedByItsOrganisation = errors.New("this invite is not signed by the organization it names, " +
	"so it is refused. " + anEarlierVersionMadeIt)

// theSignerAddressVerified is the signer's address as the base layer read it
// when it checked the signature (verifyAskSignature): the signer is read
// once, from what was verified, and never from a second decoding of the Ask.
func theSignerAddressVerified(askBytes []byte) string {
	return jsonStringField(askBytes, "signer_oobi")
}

// namesOneOrganisation refuses an invite to own that names one organisation
// to agree to and another whose key log is read: the person would agree to
// own one while their keys were bound to the other.
func (p signerPayload) namesOneOrganisation() error {
	if p.OrgAID == "" || p.OrgOOBI == "" {
		return fmt.Errorf("this invite does not name the organization it is from, so it is refused")
	}
	if p.SiteAID != p.OrgAID || p.SiteOOBI != p.OrgOOBI {
		return fmt.Errorf("this invite names two organizations, so it is refused")
	}
	return nil
}

// errOnlyAnOwnerAnswersThis refuses an invite to own that the organisation it
// names did not sign, on a device that is not one of that organisation's
// owners.
var errOnlyAnOwnerAnswersThis = errors.New("this invite is not signed by the organization it names, and this device " +
	"holds no identity that organization's key log names as an owner, so it is refused. " + anEarlierVersionMadeIt)

// theInviteToOwnIsTheOrganisations says whether an invite to own an
// organisation that exists may be shown and answered, and whether the
// organisation signed it. Each side of the relationship is proved by one of
// two things, both read from the named organisation's own key log:
//
//   - the organisation signed the invite, with the key in force in that log
//     (theOrganisationAsks). Anybody may then be asked, a person it is
//     bringing in included;
//   - or that log already names, as an owner, an owner identity this device
//     holds. An organisation whose machine is lost, or is being restored, has
//     no key to sign an invite with, and its owners are asked by the machine
//     that would replace it. Only they are: nothing is made for the
//     organisation and nobody new is introduced to whoever asks, and an
//     owner's device signs a rotation that names a new machine key only where
//     somebody with standing proposed that key (ADR-087 Amendment 6).
func (s *CoreServer) theInviteToOwnIsTheOrganisations(p signerPayload, signerOOBI, base string) (signed bool, err error) {
	if err := p.namesOneOrganisation(); err != nil {
		return false, err
	}
	if signed, err := theOrganisationAsks(p.OrgAID, p.OrgOOBI, signerOOBI, base); signed || err != nil {
		return signed, err
	}
	if _, err := s.theVerifiedParty(p.SiteAID, p.SiteOOBI, p.OrgOOBI); err != nil {
		return false, fmt.Errorf("%w (its key log could not be verified: %v)", errOnlyAnOwnerAnswersThis, err)
	}
	events, err := s.theOrganisationsEvents(p.SiteAID, p.SiteOOBI)
	if err != nil {
		return false, fmt.Errorf("%w (its key log could not be read: %v)", errOnlyAnOwnerAnswersThis, err)
	}
	return false, s.anOwnerIsNamedIn(events)
}

// anOwnerIsNamedIn refuses where the organisation's log, as events, names no
// owner identity this device holds.
func (s *CoreServer) anOwnerIsNamedIn(events []*keri.Event) error {
	if named, err := s.theOwnerIdentityNamedIn(events); err != nil || named == "" {
		return errOnlyAnOwnerAnswersThis
	}
	return nil
}

// theNameShown is the name an invite gives its organisation, or the
// organisation's identifier where that name would show as nothing.
func theNameShown(orgName, orgAID string) string {
	for _, r := range orgName {
		// Letters that are drawn as blank, besides the spaces and the
		// characters that are not drawn at all.
		if unicode.IsGraphic(r) && !unicode.IsSpace(r) && !unicode.Is(unicode.M, r) &&
			!strings.ContainsRune("\u115f\u1160\u3164\uffa0\u2800", r) {
			return orgName
		}
	}
	return orgAID
}

// whatNobodyChecked is the row a consent screen shows where nothing backs what
// an invite says of its organisation: a signature proves which identifier
// asks, never what it is called, so anybody can make an organisation and
// describe it as they like. ok is false only where the person themselves added
// or accepted that identifier as a contact, under that very name. A contact
// made by signing in there, or by an earlier invite, carries a name the
// organisation gave and the person never agreed to, and does not count.
func (s *CoreServer) whatNobodyChecked(orgAID, orgName string) (row PreviewDetail, ok bool) {
	if c, err := s.DataStore.GetContact(orgAID); err == nil && c != nil &&
		orgName != "" && c.Alias == orgName && witness.OwnerVouchesFor(*c) {
		return PreviewDetail{}, false
	}
	return PreviewDetail{
		Label: "What it says of itself",
		Value: "Its name, its picture and any role are its own word: nothing has checked them, " +
			"and you have not added it to your contacts under this name. Continue only if you were expecting this invite",
	}, true
}

// keepTheOrganisationAsAContact records the organisation, once verified, as a
// professional contact at the address its invite was served from. The one
// expected there is named, so nobody else is recorded in its place.
func (s *CoreServer) keepTheOrganisationAsAContact(orgAID, orgOOBI string) {
	contact, _, err := s.ensureKeriContactIs(orgOOBI, orgAID)
	if err != nil || contact == nil || contact.AID != orgAID {
		return
	}
	if tierRank("professional") > tierRank(contact.ContactCategory) {
		contact.ContactCategory = "professional"
		_ = s.DataStore.SaveContact(*contact)
	}
}

// theOwnerIdentityNamedIn is theOwnerIdentityTheLogNames for a log held as
// parsed events.
func (s *CoreServer) theOwnerIdentityNamedIn(events []*keri.Event) (string, error) {
	kel := make([]map[string]interface{}, 0, len(events))
	for _, ev := range events {
		var fields map[string]interface{}
		if err := json.Unmarshal(ev.Raw, &fields); err != nil {
			return "", fmt.Errorf("the organisation's key log is unreadable: %w", err)
		}
		kel = append(kel, fields)
	}
	return s.theOwnerIdentityTheLogNames(kel)
}

// signAnInviteAsThisOrganisation signs the invite fields as the organisation
// this Identity Agent is, with the key in force in its own key log, and names
// its own address as the signer's. It refuses where this Identity Agent holds
// no such key: nothing else can say an invite is this organisation's.
func (s *CoreServer) signAnInviteAsThisOrganisation(fields map[string]interface{}, orgOOBI string) ([]byte, error) {
	seed, err := s.identitySigningSeed()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrThisOrganisationSignsNoInvite, err)
	}
	defer zero(seed)
	fields["signer_oobi"] = orgOOBI
	unsigned, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	ask, err := signAsk(unsigned, seed)
	if err != nil {
		return nil, fmt.Errorf("sign the invite: %w", err)
	}
	return ask, nil
}

// EmploymentInvite is what an invite to be employed by this organisation says,
// besides who the organisation is.
type EmploymentInvite struct {
	OrgName     string // the name the consent screen shows
	SiteAID     string // the asset the employment is for, where there is one
	SiteOOBI    string
	Role        string
	InviteToken string // the code the redeem is made with
}

// SignEmploymentInvite is the add_employee Ask for inv, signed by the
// organisation this Identity Agent is with the key in force in its key log,
// and served at publicURL (WhereAnOwnersDeviceAnswers), under which the invite
// has to be served too (StoreAsk): a person's Identity Agent refuses one
// another identifier signed or another place serves.
//
// Exported for a project that keeps a roster of its own and so mints its own
// invites: only this core holds the organisation's key. It signs an invite to
// be employed by this very organisation and nothing else. It answers
// ErrThisOrganisationSignsNoInvite where there is no identity to sign as, or
// its key in force is not held here, and the refusal of the root seed itself
// (secureenclave.ErrNoRootSeed) on a machine that has neither; sign before keeping the invite, so a
// refusal keeps none.
func (s *CoreServer) SignEmploymentInvite(publicURL string, inv EmploymentInvite) ([]byte, error) {
	orgAID := s.thisIdentityAgentsIdentifier()
	if orgAID == "" {
		// A machine with no root seed is told that first, as at every other
		// act that needs one.
		held, err := storedRootSeed(s.DataDir)
		zero(held)
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: it has no identity yet", ErrThisOrganisationSignsNoInvite)
	}
	// Refused here and not first on the device of whoever scans it.
	if err := checkInviteToken(inv.InviteToken); err != nil {
		return nil, err
	}
	orgOOBI := strings.TrimRight(publicURL, "/") + "/public/oobi/" + orgAID
	return s.signAnInviteAsThisOrganisation(map[string]interface{}{
		"v":            "ASK1",
		"t":            3,
		"org_name":     inv.OrgName,
		"org_aid":      orgAID,
		"org_oobi":     orgOOBI,
		"site_aid":     inv.SiteAID,
		"site_oobi":    inv.SiteOOBI,
		"role":         inv.Role,
		"invite_token": inv.InviteToken,
	}, orgOOBI)
}

// ErrThisOrganisationSignsNoInvite is that this Identity Agent cannot sign
// with the key in force in its organisation's key log, so it mints no invite
// only that organisation can sign.
var ErrThisOrganisationSignsNoInvite = errors.New("an invite is signed with this organization's own key, " +
	"which this Identity Agent cannot sign with")

// ownershipVouchAction is the action an agreement to own an existing
// organisation names.
const ownershipVouchAction = "sign_org"

// ownershipVouchText is what a person signs to agree to own an organisation
// that exists: that the identity signerAID agrees to own orgAID, at the invite
// whose token digests to "invite", under the name the person gives.
//
// The invite is named by its digest, never by its token, so the vouch can be
// kept and shown without the code that redeems it (foundingVouchText).
func ownershipVouchText(signerAID, orgAID, inviteToken, name string) []byte {
	b, _ := json.Marshal(map[string]string{
		"v":          "VOUCH1",
		"action":     ownershipVouchAction,
		"signer_aid": signerAID,
		"org_aid":    orgAID,
		"invite":     enrolsecret.Digest(inviteToken),
		"name":       name,
	})
	return b
}

// verifyTheOwnershipVouch checks the vouch a redeem carries at an invite to
// own an organisation that exists: the agreement to own THIS organisation, at
// THIS invite, as THIS identity, signed by the key the redeem already proved
// the identity holds.
func verifyTheOwnershipVouch(a SignerAcceptance, orgAID string) error {
	if strings.TrimSpace(orgAID) == "" {
		return fmt.Errorf("this organisation has no identifier for an agreement to own it to name")
	}
	// Byte for byte against the one form such a vouch has
	// (verifyTheFoundingVouch).
	if a.VouchPayload != string(ownershipVouchText(a.PairwiseAID, orgAID, a.InviteToken, a.Name)) {
		if namesNoInvite(a.VouchPayload) {
			return fmt.Errorf("the agreement to own the organization does not name the invite it answers: it was made " +
				"by an earlier version of the Identity Agent, so update that device and scan the invite again")
		}
		return fmt.Errorf("the agreement to own the organisation is not one made by %s, for this organisation, "+
			"at this invite, in the name the redeem gives", a.PairwiseAID)
	}
	key, err := iacrypto.KeyFromVerkeyQB64(a.PublicKey)
	if err != nil {
		return fmt.Errorf("the key the redeem gives is not a key: %w", err)
	}
	if ok, err := login.VerifyString(a.VouchPayload, a.VouchSig, key); err != nil || !ok {
		return fmt.Errorf("the agreement to own the organisation is not signed by %s", a.PairwiseAID)
	}
	return nil
}

// namesNoInvite is whether vouch is an agreement to own in the form from before
// ADR-030 Amendment 7, which said nothing of its invite. It only chooses the
// words of a refusal.
func namesNoInvite(vouch string) bool {
	var said map[string]json.RawMessage
	if err := json.Unmarshal([]byte(vouch), &said); err != nil {
		return false
	}
	_, names := said["invite"]
	return !names && jsonStringField([]byte(vouch), "action") == ownershipVouchAction
}

// anAgreementRefused is why an agreement to own was not taken. It is answered
// as a redeem that proves nothing is (ErrRedeemNotProven, 403), in its own
// words: the redeemer may well have proved who they are.
type anAgreementRefused struct{ why error }

func (e anAgreementRefused) Error() string        { return e.why.Error() }
func (e anAgreementRefused) Is(target error) bool { return target == ErrRedeemNotProven }
