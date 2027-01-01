package server

// t = 10 -> owner_consent. The owner's device's half of an owner consent
// (owner_consent_types.go names the pieces): an organisation's Identity Agent
// this device owns asks its owner to approve one owner-only request somebody
// acting for them was refused. The device checks, before any screen, that the
// Ask is that Identity Agent's, served from where its key log is, for an
// organisation this device founded and still owns through the owner identity it
// minted for it, and that the request it carries is the act it names with the
// body it digests; it shows the lines the Ask carries and who asked; and on
// approval it signs IA-CONSENT-V1 with that owner identity's key, here in the
// core, and posts the signature to the organisation, which runs the request it
// froze. Consent is asked every time: the approval is bound to the Ask's exact
// bytes (bindConsent), and those bytes' digest is inside what is signed.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
	"identity-agent-core/permission"
	"identity-agent-core/store"
)

// Base-layer authenticated (no AskAuthenticator): the Ask carries sig and
// signer_oobi, and verifyAskSignature checks them against the key log the
// signer's OOBI serves, which must derive the identifier it names. The reading
// below then requires that signer to be the organisation the Ask is from.
func init() { registerAsk(ActionOwnerConsent, ownerConsentAskHandler{}) }

type ownerConsentAskHandler struct{}

func (ownerConsentAskHandler) Action() string { return "owner_consent" }

// The limits on what an Ask may ask a person to read.
const (
	maxOwnerConsentShownLines = 8
	maxOwnerConsentShownLine  = 300
	maxOwnerConsentAskerLabel = 40
)

// notAnOrganisationThisDeviceOwns is said when the Ask is for an organisation
// this device did not found, or no longer signs for as its owner.
const notAnOrganisationThisDeviceOwns = "This request is for an organisation this device does not own."

// ownerConsentChecked is what the reading found: the Ask, the owner identity
// that signs, and this device's own name for the organisation.
type ownerConsentChecked struct {
	ask   ownerConsentAsk
	owner store.MachineOwnerIdentity
	// label is the name the owner gave the organisation on this device, or "".
	label string
}

// readOwnerConsent checks everything about an Ask of action 10 that does not
// need a person, in one place for Preview and Execute, in this order: what it
// is and who signed it; that it is for an organisation this device owns, as
// the owner identity it minted for it; the request it carries; what it asks a
// person to read; and where it was served from. Each refusal is a sentence the
// person can act on, and nothing is shown unless all hold.
func (s *CoreServer) readOwnerConsent(ctx AskContext) (ownerConsentChecked, error) {
	var a ownerConsentAsk
	if err := json.Unmarshal(ctx.AskBytes, &a); err != nil {
		return ownerConsentChecked{}, errors.New("This request cannot be read, so nothing is shown. Ask for a new code.")
	}

	// 1. ASK1, t = 10, every field present, signed by the organisation it names.
	if err := ownerConsentAskIsWhole(a, ctx.Token); err != nil {
		return ownerConsentChecked{}, err
	}
	// The signer must be the organisation itself, at the very address its key
	// log is given at (whereAnAskIsFrom).
	served, signed := whereAnAskIsFrom(ctx.Base, a.Agent, a.AgentOOBI, a.SignerOOBI)
	if !signed || lastPathSegment(a.AgentOOBI) != a.Agent {
		return ownerConsentChecked{}, errors.New("This request is not signed by the organisation it names, so nothing is shown.")
	}
	if err := login.CheckExpiry(a.Expiry, time.Now()); err != nil {
		return ownerConsentChecked{}, err
	}

	// 2. For an organisation this device founded and owns, as the owner identity
	// it minted for it, which the Ask is addressed to.
	owner, label, err := s.theOwnerIdentityAskedOf(a)
	if err != nil {
		return ownerConsentChecked{}, err
	}

	// 3. The request is the act it names, with the body it digests.
	if err := ownerConsentRequestIsTheAct(a.Params); err != nil {
		return ownerConsentChecked{}, err
	}

	// 4. What a person is asked to read can be shown as it is.
	if err := ownerConsentShownCanBeRead(a.Params); err != nil {
		return ownerConsentChecked{}, err
	}

	// 5. Answered only where the organisation's key log is served
	// (whereAnAskIsFrom).
	if !served {
		return ownerConsentChecked{}, errors.New("This request was not served by the organisation it names, so nothing is shown. Scan the code the organisation shows.")
	}
	return ownerConsentChecked{ask: a, owner: owner, label: label}, nil
}

// ownerConsentAskIsWhole refuses an Ask that is not an ASK1 of action 10 with
// every field its reading needs. token is the pointer's: the answer is posted
// under it, so an Ask that names another session is not this one.
func ownerConsentAskIsWhole(a ownerConsentAsk, token string) error {
	p := a.Params
	missing := a.Agent == "" || a.AgentOOBI == "" || a.SignerOOBI == "" || a.Nonce == "" ||
		a.Dt == "" || a.Expiry == "" || a.SessionToken == "" || a.Sig == "" || len(a.To) == 0 ||
		p.Act == "" || p.Request.Method == "" || p.Request.Path == "" || p.Request.BodyDigest == "" ||
		p.KeyState == "" || p.AskedBy.Kind == "" || len(p.Shown) == 0 ||
		(p.Precondition.State == "") == (p.Precondition.None == "")
	if a.V != "ASK1" || a.T != ActionOwnerConsent || missing {
		return errors.New("This request is incomplete, so nothing is shown. Ask for a new code.")
	}
	if a.SessionToken != token {
		return errors.New("This request names another session than the code that was scanned, so nothing is shown.")
	}
	return nil
}

// theOwnerIdentityAskedOf is the owner identity this device minted for the
// organisation a names, where this device founded it with a standing, the
// identity may still sign for it, and the Ask is addressed to it; and the name
// the owner gave the organisation here. Whether the identity may sign is asked
// of the same function the sign route asks (anOwnerIdentityThatSigns,
// whyNotAnchored), so nothing is approved here that route would refuse.
func (s *CoreServer) theOwnerIdentityAskedOf(a ownerConsentAsk) (store.MachineOwnerIdentity, string, error) {
	agents, err := s.DataStore.ListAdoptedAgents()
	if err != nil {
		return store.MachineOwnerIdentity{}, "", errors.New("This device cannot read its record of the organisations it owns right now, so nothing is shown. Try again.")
	}
	why := ""
	for _, adopted := range agents {
		if adopted.SignsAsAID != a.Agent || adopted.Standing == "" || adopted.OwnerAID == "" {
			continue
		}
		if !slices.Contains(a.To, adopted.OwnerAID) {
			why = "it is not addressed to the owner identity this device holds for it"
			continue
		}
		owner, refused := s.anOwnerIdentityThatSigns(adopted.OwnerAID, &a.Agent)
		if refused != nil {
			why = refused.message
			continue
		}
		if notAnchored := s.whyNotAnchored(owner, a.Agent); notAnchored != "" {
			why = notAnchored
			continue
		}
		return owner, adopted.Label, nil
	}
	if why == "" {
		return store.MachineOwnerIdentity{}, "", errors.New(notAnOrganisationThisDeviceOwns)
	}
	return store.MachineOwnerIdentity{}, "", errors.New(notAnOrganisationThisDeviceOwns + " (" + why + ")")
}

// ownerConsentMethods are the methods an owner consent may carry.
var ownerConsentMethods = []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}

// ownerConsentRequestIsTheAct refuses a request that is not the act the Ask
// names, or whose body is not the one it digests. The act is the route the
// organisation registered, so a request it does not match is not one the
// words shown were made for.
func ownerConsentRequestIsTheAct(p ownerConsentParams) error {
	req := p.Request
	if !slices.Contains(ownerConsentMethods, req.Method) {
		return errors.New("This request asks for something an owner is not asked to approve, so nothing is shown.")
	}
	actMethod, actPattern, ok := strings.Cut(p.Act, " ")
	if !ok || actMethod != req.Method || !strings.HasPrefix(req.Path, "/api/") || !pathMatchesPattern(req.Path, actPattern) {
		return errors.New("The request this asks you to approve is not the one it describes, so nothing is shown.")
	}
	body, err := base64.StdEncoding.DecodeString(req.BodyB64)
	if err != nil || iacrypto.Blake3QB64Must(body) != req.BodyDigest {
		return errors.New("The request this asks you to approve does not carry the content it describes, so nothing is shown.")
	}
	return nil
}

// pathMatchesPattern is whether path is the route pattern segment by segment,
// a {name} matching exactly one segment. A path that carries a query, a
// fragment, an empty segment or a dot segment matches nothing: it could be
// resolved to another route than the one its segments spell.
func pathMatchesPattern(path, pattern string) bool {
	if strings.ContainsAny(path, "?#%\\") || hidesOrMovesText(path) {
		return false
	}
	got := strings.Split(path, "/")
	want := strings.Split(pattern, "/")
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if i > 0 && (got[i] == "" || got[i] == "." || got[i] == "..") {
			return false
		}
		if strings.HasPrefix(want[i], "{") && strings.HasSuffix(want[i], "}") {
			continue
		}
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// ownerConsentShownCanBeRead refuses lines a person cannot read as they are:
// too many or too long, or with characters that hide or reorder text.
func ownerConsentShownCanBeRead(p ownerConsentParams) error {
	if p.Name != "" && !ownerConsentNameCanBeRead(p.Name) {
		return errors.New("The name of this request cannot be shown as it is, so nothing is shown.")
	}
	if len(p.Shown) > maxOwnerConsentShownLines {
		return fmt.Errorf("This request has more to read than fits on one screen (more than %d lines), so nothing is shown.", maxOwnerConsentShownLines)
	}
	for _, line := range p.Shown {
		if strings.TrimSpace(line) == "" || len([]rune(line)) > maxOwnerConsentShownLine || !readableAsItIs(line) {
			return errors.New("A line of this request cannot be shown as it is, so nothing is shown.")
		}
	}
	switch p.AskedBy.Kind {
	case "owner":
	case "controller":
		if strings.TrimSpace(p.AskedBy.Label) == "" {
			return errors.New("This request does not say who asked for it, so nothing is shown.")
		}
	default:
		return errors.New("This request does not say who asked for it, so nothing is shown.")
	}
	if len([]rune(p.AskedBy.Label)) > maxOwnerConsentAskerLabel || !readableAsItIs(p.AskedBy.Label) {
		return errors.New("The name of who asked cannot be shown as it is, so nothing is shown.")
	}
	return nil
}

// readableAsItIs is whether s has none of the characters that are not shown
// as themselves (notShownAsItself): control characters, format characters
// such as zero-width ones and those that reverse or isolate the direction of
// text, and line or paragraph separators, which make a line read differently
// from what it says. A joiner that shapes the word it is in is writing.
func readableAsItIs(s string) bool {
	return !hidesOrMovesText(s)
}

// lastPathSegment is the last segment of a URL's path.
func lastPathSegment(u string) string {
	u = strings.TrimRight(u, "/")
	if i := strings.LastIndex(u, "/"); i >= 0 {
		return u[i+1:]
	}
	return u
}

// ownerConsentNames is how the organisation is named to the owner: the name
// they gave it on this device, quoted, or "your organisation".
func ownerConsentNames(label string) (inSentence, plain string) {
	if strings.TrimSpace(label) == "" {
		return "your organisation", "Your organisation"
	}
	return QuotedLabel(label), oneLineOf(label)
}

// whoAsked is the "Asked by" row: the controller by the label the owner gave
// it when they authorised it, or the owner.
func whoAsked(by ownerConsentAskedBy) string {
	if by.Kind == "owner" {
		return "You, as the owner"
	}
	return QuotedLabel(by.Label)
}

// whenItEnds is an expiry as a person reads it, in this device's time zone.
func whenItEnds(expiry string) string {
	at, err := time.Parse(time.RFC3339, expiry)
	if err != nil {
		return expiry
	}
	return at.Local().Format("Monday 2 January 2006 at 15:04")
}

func (ownerConsentAskHandler) Preview(s *CoreServer, ctx AskContext) (GenericPreview, error) {
	c, err := s.readOwnerConsent(ctx)
	if err != nil {
		return GenericPreview{}, err
	}
	name, plain := ownerConsentNames(c.label)
	// Nothing is offered to approve on a device that cannot sign it.
	if _, err := s.ownerIdentityPublicKey(c.owner); err != nil {
		return GenericPreview{}, errors.New("This device cannot use your owner key for " + name + " right now, so it cannot approve this.")
	}
	p := c.ask.Params
	details := make([]PreviewDetail, 0, len(p.Shown)+2)
	for _, line := range p.Shown {
		details = append(details, PreviewDetail{Label: "Request", Value: line})
	}
	details = append(details,
		PreviewDetail{Label: "Asked by", Value: whoAsked(p.AskedBy)},
		PreviewDetail{Label: "Ends", Value: whenItEnds(c.ask.Expiry)},
	)
	return GenericPreview{
		T: ActionOwnerConsent, Action: "owner_consent",
		Title:            "Approve for " + name,
		Subtitle:         "Asked by " + whoAsked(p.AskedBy),
		RequestName:      p.Name,
		Counterparty:     c.ask.Agent,
		CounterpartyName: plain,
		Details:          details,
		Warning:          "Approving signs exactly this request with your owner key for " + name + ", and it is carried out at once.",
	}, nil
}

func (ownerConsentAskHandler) Execute(s *CoreServer, ctx AskContext, d ScanDecision) (map[string]interface{}, error) {
	c, err := s.readOwnerConsent(ctx)
	if err != nil {
		return nil, err
	}
	// Before the key is read. A decline consents to nothing, so it needs none.
	if d.Approved {
		if err := s.thePersonMayApprove(permission.Action{Name: c.ask.Params.Act}, c.owner.AID); err != nil {
			return nil, err
		}
	}
	seed, err := s.ownerIdentitySigningSeed(c.owner)
	if err != nil {
		name, _ := ownerConsentNames(c.label)
		return nil, errors.New("This device cannot use your owner key for " + name + " right now, so nothing was signed.")
	}
	defer clear(seed)
	id := askDigest(ctx.AskBytes)
	base := strings.TrimRight(ctx.Base, "/")

	if !d.Approved {
		// Told to the organisation as the owner's own request, so it can close
		// the Ask and say so to whoever asked. Nothing is consented to either
		// way, so a decline the organisation did not take is still a decline
		// here; but the person is told it was not passed on, never that it was.
		if err := s.declineOwnerConsent(base, id, c, seed); err != nil {
			log.Printf("[owner-consent] a decline was not taken by the organisation: %v", err)
			why := ownerConsentDeclineNotTold
			var refused *ownersPostRefused
			if errors.As(err, &refused) && refused.status == http.StatusConflict {
				why = ownerConsentDeclineNotWaiting
			}
			return map[string]interface{}{"ok": true, "declined": true, "declined_recorded": false, "reason": why}, nil
		}
		return map[string]interface{}{"ok": true, "declined": true, "declined_recorded": true}, nil
	}

	// This device's machine-owner identities hold one Ed25519 key in force and
	// are never rotated (ownerIdentitySigningSeed), so none of them has a
	// post-quantum key in force and no signature_pq is sent.
	req := c.ask.Params.Request
	stamp := time.Now().UTC().Format(time.RFC3339)
	signed := canonicalOwnerConsentOver(c.ask.Agent, req.Method, req.Path, stamp, req.BodyDigest, id)
	sig, err := login.SignString(signed, seed)
	if err != nil {
		return nil, errors.New("This device could not sign the approval, so nothing was sent.")
	}
	// Checked as the organisation will check it, so a fault here is said here
	// and not as a refusal there.
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if ok, verr := login.VerifyString(signed, sig, pub); verr != nil || !ok {
		return nil, errors.New("The signature made on this device does not check, so nothing was sent.")
	}
	answer := ownerConsentAnswer{Nonce: c.ask.Nonce, Owner: c.owner.AID, Timestamp: stamp, Signature: sig}
	callback := base + "/api/owner-consents/callback?session=" + ctx.Token
	raw, err := postAnswerToTheAsker(callback, answer, 30*time.Second, true)
	var refused *answerRefused
	if errors.As(err, &refused) {
		why := refused.why
		if why == "" {
			why = http.StatusText(refused.status)
		}
		return nil, fmt.Errorf("Your organisation did not carry this out: %s", why)
	}
	if err != nil {
		return nil, errors.New(ownerConsentAnswerLost)
	}
	var outcome struct {
		Outcome string          `json:"outcome"`
		Status  int             `json:"status"`
		Body    json.RawMessage `json:"body"`
	}
	if err := json.Unmarshal(raw, &outcome); err != nil {
		return nil, errors.New(ownerConsentAnswerLost)
	}
	var body interface{}
	if len(outcome.Body) > 0 {
		_ = json.Unmarshal(outcome.Body, &body)
	}
	return map[string]interface{}{"ok": true, "outcome": outcome.Outcome, "status": outcome.Status, "body": body}, nil
}

// ownerConsentDeclineNotTold is said when the owner declined and the
// organisation did not take the decline: nothing was approved, and the Ask
// there waits until it ends.
const ownerConsentDeclineNotTold = "Declined here. Your organisation has not been told yet, so it still shows the request as waiting until it ends."

// ownerConsentDeclineNotWaiting is said when the owner declined and the
// organisation answered that the Ask no longer waits: it had been answered, or
// had ended, before the decline came.
const ownerConsentDeclineNotWaiting = "Declined here. Your organisation says this request was no longer waiting for you, so your answer changed nothing there."

// ownerConsentAnswerLost is said when the approval was sent and what the
// organisation made of it did not come back.
const ownerConsentAnswerLost = "The answer from your organisation did not arrive, so this may or may not have been carried out."

// declineOwnerConsent tells the organisation the owner declined the Ask id,
// as an ordinary request signed by the owner identity (IA-REQ-V2), which its
// gate checks as it checks any owner request.
func (s *CoreServer) declineOwnerConsent(base, id string, c ownerConsentChecked, seed []byte) error {
	path := "/api/owner-consents/" + id + "/decline"
	return postAsTheOwner(siteClient(15*time.Second, base+path), base, path, nil, c.owner.AID, c.ask.Agent, seed)
}

// postAsTheOwner posts body to path at base, signed with seed as the owner
// identity owner and for the Identity Agent agent alone.
func postAsTheOwner(client *http.Client, base, path string, body []byte, owner, agent string, seed []byte) error {
	stamp := time.Now().UTC().Format(time.RFC3339)
	sig, err := SignOwnerRequest(agent, http.MethodPost, path, stamp, body, seed)
	if err != nil {
		return err
	}
	r, err := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	r.Header.Set(headerOwnerSig, sig)
	r.Header.Set(headerOwnerTimestamp, stamp)
	r.Header.Set(headerOwnerAID, owner)
	r.Header.Set(headerOwnerFor, agent)
	r.Header.Set(headerBodyDigest, iacrypto.Blake3QB64Must(body))
	resp, err := client.Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &ownersPostRefused{path: path, status: resp.StatusCode}
	}
	return nil
}

// ownersPostRefused is an answer to postAsTheOwner other than a 2xx.
type ownersPostRefused struct {
	path   string
	status int
}

func (e *ownersPostRefused) Error() string {
	return fmt.Sprintf("the organisation answered %s with status %d", e.path, e.status)
}
