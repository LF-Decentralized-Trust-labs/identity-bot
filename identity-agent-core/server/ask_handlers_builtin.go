package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
)

// Built-in Ask actions. Each new transaction type registers here.
func init() {
	registerAsk(1, loginAsk{})
	registerAsk(2, addContactAsk{})
	registerAsk(3, addEmployeeAsk{})
	registerAsk(4, addSignerAsk{})
}

// tierRank orders the escalation tiers so we only ever escalate, never downgrade.
func tierRank(c string) int {
	switch c {
	case "transactional":
		return 0
	case "general":
		return 1
	case "professional":
		return 2
	case "trusted":
		return 3
	default:
		return 0
	}
}

// ---- t=1: login (the RP asks you to prove who you are) ----

type loginAsk struct{}

func (loginAsk) Action() string { return "login" }

// AskAuth: login establishes the asker itself, and more strictly than the base
// layer could. verifyChallengeSig checks the challenge against the key the
// site's own address publishes, and where the challenge claims an anchor,
// verifyDelegationAnchor requires a delegated inception naming it.
func (loginAsk) AskAuth() askAuth { return authSelfVerifying }

func (loginAsk) Preview(s *CoreServer, ctx AskContext) (GenericPreview, error) {
	if s.loginHandler == nil {
		return GenericPreview{}, fmt.Errorf("login handler unavailable")
	}
	req := login.StartLoginRequest{SessionToken: ctx.Token, RPSessionURL: ctx.Base}
	var pv *login.LoginPreviewResponse
	var err error
	// The scanned Ask is the challenge when it was fetched from the very
	// address the challenge is read from, so it is checked without a second
	// fetch; any other spelling of the address is fetched as before.
	if len(ctx.AskBytes) > 0 && ctx.URL == strings.TrimRight(ctx.Base, "/")+"/i/"+ctx.Token {
		pv, err = s.loginHandler.PreviewFetched(req, ctx.AskBytes)
	} else {
		pv, err = s.loginHandler.Preview(req)
	}
	if err != nil {
		return GenericPreview{}, err
	}
	details := siteNameDetails(pv.AskedFrom, pv.Audience)
	details = append(details, disclosureDetails(pv.RequestedDisclosures, pv.DisclosurePreview)...)
	// A site can ask for credentials and a trust score as well as fields.
	// Listing only the fields and then saying "only the fields above will be
	// shared" understated what approving does.
	for _, rc := range pv.RequestedCredentials {
		details = append(details, PreviewDetail{
			Label: credentialLabel(rc.SchemaSAID),
			Value: credentialRequestValue(rc),
		})
	}
	if pv.RequestedScore != nil {
		details = append(details, PreviewDetail{Label: "Trust score", Value: scoreRequestValue(pv.RequestedScore)})
	}
	details = append(details, frontEndDetails(pv.FrontEnd, pv.LastsUntilEnded, pv.DevicePlatform, pv.DeviceName)...)
	return GenericPreview{
		T: 1, Action: "login", Title: "Sign-in request",
		Subtitle: pv.AskedFrom, Counterparty: pv.SiteAID, Details: details,
		Warning: shareWarning(pv.FrontEnd != "" || pv.DevicePlatform != "" || pv.LastsUntilEnded),
	}, nil
}

// shareWarning closes the sign-in's consent. Where the list also says which
// front end asks, on what device, and how long it lasts, those rows describe the
// sign-in and are not shared, so the sentence names only what is.
func shareWarning(describesTheSignIn bool) string {
	if describesTheSignIn {
		return "Only the details, credentials and score listed above are shared, not the front end, device or how long it lasts."
	}
	return "Only what is listed above is shared."
}

// siteNameLabel heads the row that shows what a site calls itself. Nothing
// checks that name, and the label says so.
const siteNameLabel = "What the site calls itself (not checked)"

// siteNameDetails is that row, for a site that calls itself anything but the
// address its sign-in came from, which the screen already names. The name is a
// row of its own, as an installed app's device name is, so it can finish no
// sentence of the Identity Agent's. The person's answer is signed for this
// name, so one that cannot be shown as it is written is said to be there.
func siteNameDetails(askedFrom, audience string) []PreviewDetail {
	name := login.SiteNameUnchecked(askedFrom, audience)
	if name == "" {
		return nil
	}
	if shownAudience(name) != nil {
		name = "a name that cannot be shown as it is written"
	}
	return []PreviewDetail{{Label: siteNameLabel, Value: name}}
}

// otherFieldLabel heads a row for a field this Identity Agent does not know. The
// field's name is text the site wrote, so it is the row's value and never its
// label: a label is the Identity Agent's own word.
const otherFieldLabel = "The site also asks for (its own words)"

// disclosureDetails is a row for each field the site asks for.
func disclosureDetails(fields []string, values map[string]string) []PreviewDetail {
	details := make([]PreviewDetail, 0, len(fields))
	for _, f := range fields {
		switch {
		case f == "display_name" || f == "email":
			details = append(details, PreviewDetail{Label: f, Value: values[f]})
		case shownAudience(f) != nil:
			details = append(details, PreviewDetail{Label: otherFieldLabel, Value: "a name that cannot be shown as it is written"})
		default:
			details = append(details, PreviewDetail{Label: otherFieldLabel, Value: f})
		}
	}
	return details
}

// credentialLabel names a credential a site asks for by its schema's identifier.
// The site writes that identifier, so text that is none stays out of the label.
func credentialLabel(schemaSAID string) string {
	if !iacrypto.IsIdentifierQB64(schemaSAID) {
		return "Credential of an unknown kind"
	}
	return "Credential " + shortSAID(schemaSAID)
}

// deviceNameLabel heads the row that shows what an installed app calls its
// device. Nothing checks that name, and the label says so.
const deviceNameLabel = "What the app calls it (not checked)"

// frontEndDetails are the rows that tell the person which kind of front end is
// asking and how long approving lasts, so a screen that lists a sign-in's
// details shows them before the person approves (ADR-072 Amendment 3). An
// installed app's approval lasts until it is ended, which is said in so many
// words; a sign-in that names no kind says nothing about one.
func frontEndDetails(frontEnd string, lastsUntilEnded bool, devicePlatform, deviceName string) []PreviewDetail {
	var out []PreviewDetail
	switch frontEnd {
	case login.FrontEndInstalledApp:
		out = append(out, PreviewDetail{Label: "Front end", Value: "an installed app"})
	case login.FrontEndBrowser:
		out = append(out, PreviewDetail{Label: "Front end", Value: "a web browser"})
	}
	out = append(out, deviceDetails(devicePlatform, deviceName)...)
	if lastsUntilEnded {
		out = append(out, PreviewDetail{Label: "Lasts", Value: "until you end it, in My apps"})
	}
	return out
}

// deviceDetails says which device an installed app runs on. The kind of
// device is what the core proved from the key's hardware, so it is the Device
// row. The name is the installed app's own word, so it is a row of its own,
// labelled as the app's and as not checked, rather than quoted inside the Device row: a name can
// hold any quotation mark, so it could close a quote it sat in and make the
// rest read as the Identity Agent's own words. Nothing when the sign-in names
// no proved platform.
func deviceDetails(platform, name string) []PreviewDetail {
	var kind string
	switch platform {
	case login.DeviceAndroid:
		kind = "an Android device"
	case login.DeviceApple:
		kind = "an Apple device"
	case login.DeviceTPM:
		kind = "a computer"
	case login.DeviceVirtualTPM:
		kind = "a virtual computer (whoever runs its host can read its key)"
	default:
		return nil
	}
	out := []PreviewDetail{{Label: "Device", Value: kind}}
	if name = login.CleanDeviceName(name); name != "" {
		out = append(out, PreviewDetail{Label: deviceNameLabel, Value: name})
	}
	return out
}

// credentialRequestValue says what approving would actually do about this
// credential — including that it would present nothing, which is the case a
// user needs to see before a site rejects them for it.
func credentialRequestValue(rc login.CredentialRequestPreview) string {
	switch {
	case rc.Held && rc.Required:
		return "required — will be presented"
	case rc.Held:
		return "optional — will be presented"
	case rc.Required:
		return "required — you hold none, sign-in may be refused"
	default:
		return "optional — you hold none, nothing presented"
	}
}

// scoreRequestValue says what approving would do about the score a site asks
// for. Nothing measures one yet, so the person has none.
func scoreRequestValue(rs *login.RequestedScore) string {
	v := "you have none, and the site is told that nobody has measured one"
	if rs.Required {
		v = "required; you have none, so no sign-in will be sent"
	}
	switch {
	case rs.MinBand == "red" || rs.MinBand == "amber" || rs.MinBand == "green":
		v += " (site asks for band " + rs.MinBand + " or better)"
	case rs.MinBand != "": // the site's own text, which finishes no sentence here
		v += " (site asks for a band that does not exist)"
	case rs.MinScore > 0:
		v += fmt.Sprintf(" (site asks for %d or better)", rs.MinScore)
	}
	return v
}

// shortSAID keeps a schema identifier recognisable without filling the row.
func shortSAID(said string) string {
	if len(said) > 12 {
		return said[:12] + "…"
	}
	return said
}

func (loginAsk) Execute(s *CoreServer, ctx AskContext, d ScanDecision) (map[string]interface{}, error) {
	req := login.StartLoginRequest{SessionToken: ctx.Token, RPSessionURL: ctx.Base}
	if !d.Approved {
		s.loginHandler.Decline(req)
		return map[string]interface{}{"ok": true, "declined": true}, nil
	}
	res, err := s.loginHandler.Approve(req)
	if err != nil {
		return nil, err
	}
	// Foundational layer: logging in is a KERI interaction, so the site becomes (at least) a
	// transactional contact. Best-effort — never fail a successful login over this. It is
	// recorded after the person is answered: the sign-in is already complete, and the
	// fetch of the site's key log it takes should not hold up the screen that says so.
	if siteOOBI := jsonStringField(ctx.AskBytes, "site_oobi"); siteOOBI != "" {
		if !s.inBackground(func(context.Context) { s.recordSiteAsContact(siteOOBI) }) {
			log.Printf("[identity-agent-core] login: the site was not recorded as a contact: the Identity Agent is stopping")
		}
	}
	return res, nil
}

// recordSiteAsContact records a site the person has just signed in to as a
// transactional contact. It runs on its own after the answer, so a failure is
// logged, and a panic is caught rather than ending the Identity Agent.
func (s *CoreServer) recordSiteAsContact(siteOOBI string) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("[identity-agent-core] login: recording the site as a contact failed: %v", rec)
		}
	}()
	if _, _, cerr := s.EnsureKeriContact(siteOOBI); cerr != nil {
		log.Printf("[identity-agent-core] login: could not record site as transactional contact: %v", cerr)
	}
}

// ---- t=2: add-contact (a peer asks to become your contact) ----

type addContactAsk struct{}

func (addContactAsk) Action() string { return "add_contact" }

type addContactPayload struct {
	AskerAID   string `json:"asker_aid"`
	AskerOOBI  string `json:"asker_oobi"`
	AskerAlias string `json:"asker_alias"`
	SignerOOBI string `json:"signer_oobi"`
}

// namesItsSigner refuses an add-contact Ask that asks for somebody other than
// whoever signed it. The person approves "this one wants to be your contact",
// and approving makes an identifier of our own for that contact and sends it
// our details: so the one asked about must be the one asking, proved by the
// signature the base layer checked against signer_oobi. A signer naming
// another's address would otherwise send our details where it chose, and set
// up a relationship the other never asked for.
func (p addContactPayload) namesItsSigner() error {
	// The address asked about is the very address the signature was checked
	// against, not one that merely ends the same way: a different address
	// could serve somebody else's log under that name.
	signer := identifierOfOOBI(p.SignerOOBI)
	if signer == "" || p.AskerOOBI != p.SignerOOBI || (p.AskerAID != "" && p.AskerAID != signer) {
		return fmt.Errorf("this contact request asks for an identifier other than the one that signed it, " +
			"so it is refused")
	}
	return nil
}

// identifierOfOOBI is the identifier an OOBI address names: its last path
// segment, as resolveSignerKey reads it.
func identifierOfOOBI(oobi string) string {
	aid := strings.TrimRight(oobi, "/")
	if i := strings.LastIndex(aid, "/"); i >= 0 {
		aid = aid[i+1:]
	}
	return aid
}

func (addContactAsk) Preview(s *CoreServer, ctx AskContext) (GenericPreview, error) {
	var p addContactPayload
	_ = json.Unmarshal(ctx.AskBytes, &p)
	if p.AskerOOBI == "" {
		return GenericPreview{}, fmt.Errorf("add-contact Ask missing asker_oobi")
	}
	if err := p.namesItsSigner(); err != nil {
		return GenericPreview{}, err
	}
	name := p.AskerAlias
	if name == "" {
		name = p.AskerAID
	}
	// Accepting sends our details back — show exactly which ones, from the
	// action's own declaration, so the consent screen and the payload cannot
	// disagree.
	fields, err := declaredDisclosure(2)
	if err != nil {
		return GenericPreview{}, err
	}
	profile, _ := s.DataStore.GetProfile()
	return GenericPreview{
		T: 2, Action: "add_contact", Title: "Contact request",
		Subtitle: name + " wants to be your contact", Counterparty: p.AskerAID,
		Details:     disclosureRows(fields, profile),
		TierOptions: []string{"general", "trusted", "professional"}, DefaultTier: "general",
		Warning: disclosureSummary(fields),
	}, nil
}

func (addContactAsk) Execute(s *CoreServer, ctx AskContext, d ScanDecision) (map[string]interface{}, error) {
	if !d.Approved {
		return map[string]interface{}{"ok": true, "declined": true}, nil
	}
	var p addContactPayload
	if err := json.Unmarshal(ctx.AskBytes, &p); err != nil || p.AskerOOBI == "" {
		return nil, fmt.Errorf("add-contact Ask missing asker_oobi")
	}
	if err := p.namesItsSigner(); err != nil {
		return nil, err
	}
	// Foundational layer establishes the baseline transactional/keri contact.
	// Recorded only as the identifier that signed: an address that answers
	// with another identifier is refused before anything is kept.
	contact, _, err := s.ensureKeriContactIs(p.AskerOOBI, identifierOfOOBI(p.SignerOOBI))
	if err != nil {
		return nil, err
	}
	// Escalate to the chosen tier (default general), never downgrade.
	tier := d.Tier
	if tier == "" {
		tier = "general"
	}
	if contact, err = s.raiseContactTo(tier, contact.AID); err != nil {
		return nil, err
	}
	// Tell the asker we accepted, so they record us too (best-effort).
	s.inBackground(func(context.Context) { s.sendIntroduction(contact.AID, p.AskerOOBI, 2) })
	return map[string]interface{}{"ok": true, "contact_aid": contact.AID, "tier": contact.ContactCategory}, nil
}

// sendIntroduction tells a peer who we are, inside the envelope.
//
// What we send about ourselves comes from the action's `discloses` declaration
// — the same list the consent screen showed — not from whatever the profile
// happens to hold.
//
// It carries no claim about who sent it. That is what the envelope establishes,
// and a field saying so would be a field somebody could fill in. It also needs
// no signature of its own: signing as the identity requires a key the agent
// does not hold, which is why this went out unsigned and was refused when it
// was its own plaintext request.
func (s *CoreServer) sendIntroduction(aid, oobiURL string, actionCode int) {
	ourIdentity, err := s.DataStore.GetIdentity()
	if err != nil || ourIdentity == nil {
		return
	}
	publicURL := s.EndpointService.CurrentURL()
	if publicURL == "" {
		return
	}
	fields, derr := declaredDisclosure(actionCode)
	if derr != nil {
		log.Printf("[identity-agent-core] introduction: refusing to send, %v", derr)
		return
	}
	ourOOBI := fmt.Sprintf("%s/public/oobi/%s", publicURL, ourIdentity.AID)
	ourAlias := ourIdentity.AID
	if len(ourAlias) >= 12 {
		ourAlias = ourAlias[:12] + "..."
	}
	profile, _ := s.DataStore.GetProfile()
	jcard, photo := buildDisclosure(fields, profile, ourIdentity.AID, ourOOBI)
	if jcard.FullName != "" {
		ourAlias = jcard.FullName
	}
	payload := map[string]interface{}{
		"alias":    ourAlias,
		"oobi_url": ourOOBI,
		"jcard":    jcard,
	}
	if photo != "" {
		payload["photo"] = photo
	}
	if err := s.introduceOurselvesTo(aid, oobiURL, payload); err != nil {
		log.Printf("[introduction] could not tell %s who we are: %v", aid, err)
	}
}

// jsonStringField pulls a top-level string field out of raw JSON without a full struct.
func jsonStringField(raw []byte, field string) string {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	var v string
	if r, ok := m[field]; ok {
		_ = json.Unmarshal(r, &v)
	}
	return v
}
