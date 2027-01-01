package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"identity-agent-core/login"
)

// t = 3 -> add_employee. An organization invites an individual to join as an
// employee. Unlike login (minted by the RP website) and add_contact (a symmetric
// peer ceremony), this is minted by the ORG and carries the target portal so the
// accepting individual derives their STABLE per-site pairwise AID against it — the
// same AID they later present at that portal's login. Approval enrolls that AID in
// the org's active-employee list; the portal's membership gate (MembershipSource ==
// "employees") then recognizes the employee by AID alone. No credential (AID
// method); the credential path stays available as the additive second gate.
type addEmployeeAsk struct{}

func (addEmployeeAsk) Action() string { return "add_employee" }

type addEmployeePayload struct {
	OrgName     string `json:"org_name"`
	OrgAID      string `json:"org_aid"`
	OrgOOBI     string `json:"org_oobi"`
	SiteAID     string `json:"site_aid"`
	SiteOOBI    string `json:"site_oobi"`
	Role        string `json:"role"`
	InviteToken string `json:"invite_token"`
}

func (addEmployeeAsk) Preview(s *CoreServer, ctx AskContext) (GenericPreview, error) {
	var p addEmployeePayload
	if err := json.Unmarshal(ctx.AskBytes, &p); err != nil || checkInviteToken(p.InviteToken) != nil {
		return GenericPreview{}, fmt.Errorf("add-employee Ask missing a readable invite_token")
	}
	// Nothing is shown in an organisation's name that its own key did not ask.
	if err := anEmploymentInviteIsTheOrganisations(p, ctx.AskBytes, ctx.Base); err != nil {
		return GenericPreview{}, err
	}
	org := theNameShown(p.OrgName, p.OrgAID)
	sub := "Join " + org + " as an employee"
	if p.Role != "" {
		sub = "Join " + org + " as " + p.Role
	}
	// Joining hands the org details about you — show which, from the action's
	// own declaration, so the screen and the redeem body cannot disagree.
	fields, ferr := declaredDisclosure(3)
	if ferr != nil {
		return GenericPreview{}, ferr
	}
	profile, _ := s.DataStore.GetProfile()
	details := []PreviewDetail{
		{Label: "Organization", Value: org},
		{Label: "Role", Value: p.Role},
	}
	if row, unproved := s.whatNobodyChecked(p.OrgAID, p.OrgName); unproved {
		details = append(details, row)
	}
	details = append(details, disclosureRows(fields, profile)...)
	return GenericPreview{
		T: 3, Action: "add_employee", Title: "Employment invitation",
		Subtitle: sub, Counterparty: p.OrgAID,
		Details: details,
		Warning: disclosureSummary(fields),
	}, nil
}

func (addEmployeeAsk) Execute(s *CoreServer, ctx AskContext, d ScanDecision) (map[string]interface{}, error) {
	if !d.Approved {
		return map[string]interface{}{"ok": true, "declined": true}, nil
	}
	var p addEmployeePayload
	if err := json.Unmarshal(ctx.AskBytes, &p); err != nil || checkInviteToken(p.InviteToken) != nil {
		return nil, fmt.Errorf("add-employee Ask missing a readable invite_token")
	}
	// Checked again here, before an identifier is made for the organisation
	// or anything about the person is sent.
	if err := anEmploymentInviteIsTheOrganisations(p, ctx.AskBytes, ctx.Base); err != nil {
		return nil, err
	}
	if s.loginHandler == nil {
		return nil, fmt.Errorf("add_employee requires the login engine (desktop) to derive the portal relationship")
	}

	// 1) Derive our STABLE pairwise AID for the ORG — your "employee number".
	//    Anchoring on the org (not any one portal asset) means the same AID works
	//    on every asset the org delegates, now or later, with zero re-enrollment;
	//    login reuses it via the challenge's relationship anchor (also the org).
	//    This is the same anchor the signer flow uses, so signer + employee
	//    rows in the org roster are one consistent identifier space. It is
	//    the organisation that signed the invite, never the site it names.
	anchorAID, anchorOOBI := p.OrgAID, p.OrgOOBI
	// The organisation is verified first: its key log must derive the
	// identifier the key is made from (the key derivation contract, purpose 2).
	party, perr := s.theVerifiedParty(anchorAID, anchorOOBI, p.OrgOOBI)
	if perr != nil {
		return nil, fmt.Errorf("the organization could not be verified, so no identifier was made for it: %w", perr)
	}
	// 2) Keep the organisation as a contact (professional tier) without the
	//    add_contact ceremony: accepting an employment invite is itself the
	//    explicit, mutual act. Only once it is verified, and as itself.
	s.keepTheOrganisationAsAContact(p.OrgAID, p.OrgOOBI)
	rel, rerr := s.loginHandler.GetOrCreateRelationship(party, &login.ChallengeBundle{SiteAID: anchorAID, SiteOOBI: anchorOOBI})
	if rerr != nil || rel == nil || rel.PairwiseAID == "" {
		return nil, fmt.Errorf("derive org relationship: %w", rerr)
	}

	// 3) Redeem at the org: hand them our pairwise AID plus exactly the profile
	//    fields this action declares — the same ones the consent screen listed —
	//    so the roster can show a real person without us volunteering more.
	fields, ferr := declaredDisclosure(3)
	if ferr != nil {
		return nil, ferr
	}
	profile, _ := s.DataStore.GetProfile()
	sent := disclosureBody(fields, profile, map[string]string{
		"pairwise_aid": rel.PairwiseAID,
		"oobi":         rel.RelayOOBI,
	})
	redeem, err := s.proveAnEmployeeRedeem(p, rel, sent)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(redeem)
	if err != nil {
		return nil, err
	}
	redeemURL := strings.TrimRight(ctx.Base, "/") + "/api/employees/invites/" + p.InviteToken + "/redeem"
	resp, err := siteClient(15*time.Second, redeemURL).Post(redeemURL, "application/json", strings.NewReader(string(body)))
	if err != nil {
		return nil, fmt.Errorf("redeem employee invite: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		// Carry the org's explanation through (e.g. "employee invite already
		// used") so the person sees a real reason, not a status code.
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		reason := strings.TrimSpace(string(msg))
		if reason == "" {
			reason = fmt.Sprintf("status %d", resp.StatusCode)
		}
		return nil, fmt.Errorf("the organization declined: %s", reason)
	}

	org := theNameShown(p.OrgName, p.OrgAID)
	return map[string]interface{}{
		"ok":           true,
		"employer":     org,
		"role":         p.Role,
		"pairwise_aid": rel.PairwiseAID,
		"status":       "pending", // the org must approve before access is granted
	}, nil
}

// proveAnEmployeeRedeem is what is sent to answer the invite p: the fields in
// sent, and the proof that this device holds the identifier it made for the
// organisation (VerifyEmployeeRedeem).
func (s *CoreServer) proveAnEmployeeRedeem(p addEmployeePayload, rel *login.SiteRelationship, sent map[string]string) (map[string]interface{}, error) {
	seed, err := s.loginHandler.RelationshipSeed(rel)
	if err != nil {
		return nil, fmt.Errorf("the key of the identifier made for the organization: %w", err)
	}
	defer zero(seed)
	keyLog, err := s.relationshipKeyLogRecords(rel, seed)
	if err != nil {
		return nil, fmt.Errorf("the key log the organization checks this answer against: %w", err)
	}
	signedAt := time.Now().UTC().Format(time.RFC3339)
	// The name is read back from what is sent, so what is signed is what is
	// sent, whatever the action declares.
	signature, err := login.SignString(string(EmployeeRedeemSigningInput(p.InviteToken, p.OrgAID, EmployeeRedeemRequest{
		PairwiseAID: rel.PairwiseAID, Name: sent[discloseName], OOBI: sent["oobi"], SignedAt: signedAt,
	})), seed)
	if err != nil {
		return nil, fmt.Errorf("sign the answer to the invitation: %w", err)
	}
	redeem := make(map[string]interface{}, len(sent)+3)
	for k, v := range sent {
		redeem[k] = v
	}
	redeem["signed_at"], redeem["key_log"], redeem["signature"] = signedAt, keyLog, signature
	return redeem, nil
}

// anEmploymentInviteIsTheOrganisations refuses an invite to be employed that
// the organisation it names did not sign, or that was served from another
// place than that organisation's address
// (an_invite_is_signed_by_the_organisation_it_names.go).
func anEmploymentInviteIsTheOrganisations(p addEmployeePayload, askBytes []byte, base string) error {
	signed, err := theOrganisationAsks(p.OrgAID, p.OrgOOBI, theSignerAddressVerified(askBytes), base)
	if err == nil && !signed {
		err = errNotSignedByItsOrganisation
	}
	return err
}
