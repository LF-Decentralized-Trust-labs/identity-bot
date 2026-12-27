package server

import (
	"errors"
	"fmt"
	"log"
	"time"

	"identity-agent-core/asset"
	"identity-agent-core/authorisation"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// errNoCreatorNamed refuses a request an AI agent's body made that does not name
// the creator's grant, its schema and its body credential.
var errNoCreatorNamed = errors.New("a request an AI agent's body made must name its creator's grant, the grant's schema and the creator's body credential")

// issueAssetCredential issues one credential built from the asset template —
// a grant, or a body binding — from the owner's registry to an asset, and does
// everything that makes it provable: the attributes are checked against the
// schema first, it is issued only into a registry so it can be withdrawn, it is
// stored, and the event that anchors it in the owner's log is stored signed.
//
// One path for every asset credential, so a rule added for one kind — a check,
// a signature, a lapse — reaches all of them.
//
// by is who authorised it, written into the credential where its schema admits
// it: an edge to their machine's Controller Grant and the request they signed.
func (s *CoreServer) issueAssetCredential(
	kind *schemas.AssetGrant, holder, issuer string, claims map[string]interface{}, expiry string, by coretypes.Authority,
) (string, error) {
	if s.KeriDriver == nil {
		return "", fmt.Errorf("keri driver unavailable")
	}
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		return "", fmt.Errorf("no owner identity")
	}
	// An identity still waiting for its approval is granted nothing unless
	// that approval is asked for: then the grant is kept behind it.
	if err := s.refuseWhileApprovalIsNotAsked(holder); err != nil {
		return "", err
	}
	// A request an AI agent's body made rests on its creator's grant and body
	// credential. Refused before anything is prepared or kept, on every path:
	// where the grant is not prepared first it would otherwise be issued and
	// then withdrawn.
	if by.Request != nil && by.Request.Kind == authorisation.KindAIAgentBody &&
		(by.CreatorGrant == "" || by.CreatorGrantSchema == "" || by.CreatorBody == "") {
		return "", errNoCreatorNamed
	}
	// Issuing as the identity writes into its key log, which only the holder
	// of its key may sign. Where that is another device nothing is written
	// here: a grant is prepared for that device to sign, and anything else
	// says why it cannot be done here.
	keyHere := true
	if issuer == identity.AID {
		switch err := s.keyCanSign(); {
		case errors.Is(err, errKeyElsewhere):
			keyHere = false
			// Built on the key log as the device that holds the key has it:
			// whatever it signed that is not here yet is taken up first.
			if _, err := s.adoptWhatTheDeviceSigned(nil); err != nil {
				log.Printf("[grants] %v", err)
			}
			s.askAgainForWithdrawals()
		case err != nil:
			// Held here and unreadable right now: reported, and nothing is
			// asked of another device, since there is none.
			return "", err
		}
	}
	if err := s.itsKeyLogHolds(issuer); err != nil {
		return "", err
	}
	claims["i"] = holder
	claims["asset_type"] = kind.AssetType
	if expiry != "" {
		claims["valid_until"] = expiry
	}
	// One request authorises one credential.
	var requestDigest string
	if by.Request != nil && kind.HasEdges() {
		requestDigest = iacrypto.Blake3QB64Must([]byte(by.Request.Signed))
		if used, err := s.DataStore.CredentialRequestUsed(requestDigest); err != nil || used {
			return "", fmt.Errorf("this request already authorised a credential, and authorises no other")
		}
	}
	edges := nameAuthority(by, kind, claims)
	if err := kind.CheckAttributes(claims); err != nil {
		return "", err
	}
	// Issue into the owner's registry, so the credential is revoked by an event
	// in that registry's log, anchored in the owner's key log, which anybody can
	// check. There is no unrevocable fallback: a credential that cannot be
	// withdrawn is not one this software issues for an asset. Where the key is
	// elsewhere a registry not yet made cannot be made here either.
	var registrySAID string
	if keyHere {
		if registrySAID, err = s.ensureRegistry(issuer); err != nil {
			return "", fmt.Errorf("no registry to issue in: %w", err)
		}
	} else if reg, err := s.DataStore.GetRegistryByIssuer(issuer); err == nil && reg != nil && reg.VcpRawB64 != "" {
		registrySAID = reg.RegistrySAID
	} else {
		// No registry yet: its inception is asked of the device that holds
		// the key first, and the grant is built on it once it is signed.
		preparer, can := s.KeriDriver.(drivers.PreparedIssuer)
		if !can || !signedOnAnotherDevice(kind) {
			return "", errKeyElsewhere
		}
		reg, err := preparer.PrepareRegistryInception(issuer)
		if err != nil {
			return "", err
		}
		if _, err := s.awaitRegistry(reg, grantSpec{Schema: kind.Schema.SAID, Issuer: issuer, Claims: claims, Edges: edges,
			Holder: holder, Expiry: expiry, RequestDigest: requestDigest, About: by.About, Grant: by.ControllerGrant, GrantSchema: by.ControllerGrantSchema, Request: by.Request,
			CreatorGrant: by.CreatorGrant, CreatorGrantSchema: by.CreatorGrantSchema, CreatorBody: by.CreatorBody}); err != nil {
			return "", err
		}
		return "", errKeyElsewhere
	}
	preparer, canPrepare := s.KeriDriver.(drivers.PreparedIssuer)
	if !canPrepare {
		if !keyHere {
			return "", errKeyElsewhere
		}
		// The issuance and its anchor are kept first, together. A credential
		// whose issuance cannot be proved is not issued.
		keptInside := s.engineKeepsCredentialLogs()
		result, err := s.KeriDriver.IssueCredentialInRegistry(issuer, claims, kind.Schema.SAID, holder, edges, registrySAID)
		if err == nil && !keptInside {
			err = s.keepAfter(issuer, result.SequenceNumber, result.IxnRawBytesB64, result.IssRawBytesB64)
		}
		if err != nil {
			return "", fmt.Errorf("%s was not issued: %w", kind.Schema.Name, err)
		}
		return s.finishIssuance(kind, result, holder, issuer, expiry, registrySAID, requestDigest, by)
	}
	// Built first and checked against the request it rests on before anything
	// is written, so a credential that does not rest on its request never
	// reaches the key log, rather than being issued and withdrawn.
	prepared, err := preparer.PrepareCredentialInRegistry(issuer, claims, kind.Schema.SAID, holder, edges, registrySAID)
	if err != nil {
		return "", fmt.Errorf("%s was not issued: %w", kind.Schema.Name, err)
	}
	if err := s.checkAuthorisationOf(prepared.AcdcRaw, issuer, "", "", by); err != nil {
		return "", fmt.Errorf("%s was not issued: it does not rest on the request that asked for it: %w", kind.Schema.Name, err)
	}
	if !keyHere {
		if !signedOnAnotherDevice(kind) {
			return "", errKeyElsewhere
		}
		if _, err := s.awaitSignature(kind, prepared, grantSpec{Schema: kind.Schema.SAID, Issuer: issuer, Claims: claims, Edges: edges,
			Holder: holder, Expiry: expiry, RequestDigest: requestDigest, About: by.About, Grant: by.ControllerGrant, GrantSchema: by.ControllerGrantSchema, Request: by.Request,
			CreatorGrant: by.CreatorGrant, CreatorGrantSchema: by.CreatorGrantSchema, CreatorBody: by.CreatorBody}); err != nil {
			return "", err
		}
		return "", errKeyElsewhere
	}
	s.engineKeepsCredentialLogs()
	result, err := preparer.AppendPreparedIssuance(issuer, prepared)
	if err != nil {
		return "", fmt.Errorf("%s was not issued: %w", kind.Schema.Name, err)
	}
	return s.finishIssuance(kind, result, holder, issuer, expiry, registrySAID, requestDigest, by)
}

// finishIssuance records a credential just appended: the credential, the
// request it was issued on, and the check of it against that request with the
// order of events read from the key log.
func (s *CoreServer) finishIssuance(kind *schemas.AssetGrant, result *drivers.DriverIssueCredentialResponse,
	holder, issuer, expiry, registrySAID, requestDigest string, by coretypes.Authority) (string, error) {
	// Fixed-width to the nanosecond, so two credentials issued in one second
	// still order correctly as text, which is how the newest is picked.
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z07:00")
	if err := s.DataStore.SaveCredential(store.CredentialRecord{
		SAID:           result.AcdcSaid,
		IssuerAID:      issuer,
		HolderAID:      holder,
		SchemaSAID:     kind.Schema.SAID,
		AcdcJson:       result.AcdcJsonB64,
		IxnSAID:        result.IxnSaid,
		IssuedAt:       now,
		Status:         "issued",
		Format:         "acdc",
		CredentialType: kind.Schema.Name,
		ExpiryDate:     expiry,
		RegistrySAID:   registrySAID,
		IssSAID:        result.IssSaid,
	}); err != nil {
		log.Printf("[asset] failed to persist %s %s: %v", kind.Schema.Name, result.AcdcSaid, err)
	}
	// The request is kept with the credential; a request that has authorised
	// another meanwhile is refused here.
	if requestDigest != "" {
		if err := s.DataStore.KeepCredentialRequest(result.AcdcSaid, requestDigest, by.Request.Body); err != nil {
			s.withdrawIssued(result.AcdcSaid)
			return "", fmt.Errorf("%s was not issued: %w", kind.Schema.Name, err)
		}
	}
	// The rule anybody will apply to it later, applied now with the order of
	// events read from where each is anchored.
	if err := s.checkAuthorisation(result.AcdcSaid, by); err != nil {
		s.withdrawIssued(result.AcdcSaid)
		return "", fmt.Errorf("%s was not issued: it does not rest on the request that asked for it: %w", kind.Schema.Name, err)
	}
	// The interaction anchoring it goes to the identity's witnesses.
	s.witnessOwnLog()
	return result.AcdcSaid, nil
}

// withdrawIssued revokes a credential just issued that is not to be handed
// out, and marks it so whatever the registry says.
func (s *CoreServer) withdrawIssued(said string) {
	if rec, _ := s.DataStore.GetCredential(said); rec != nil {
		if _, _, err := s.withdrawCredential(rec); err != nil {
			log.Printf("[asset] %s was issued and is not to be used, and its revocation failed: %v", said, err)
			_ = s.DataStore.UpdateCredentialStatus(said, "revoked")
		}
	}
}

// ensureRegistry returns the issuer's TEL registry SAID, incepting one (backerless,
// anchored in the issuer KEL) on first use and persisting it. One registry per issuer.
func (s *CoreServer) ensureRegistry(issuerRootAID string) (string, error) {
	if reg, err := s.DataStore.GetRegistryByIssuer(issuerRootAID); err == nil && reg != nil {
		if reg.VcpRawB64 != "" {
			return reg.RegistrySAID, nil
		}
		noteRegistryWithoutInception(reg)
	}
	if s.KeriDriver == nil {
		return "", fmt.Errorf("keri driver unavailable")
	}
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		return "", fmt.Errorf("no owner identity")
	}
	// The inception is checked before it is kept: it has to verify and be the
	// registry it says it is. It is kept with its anchor in the issuer's key
	// log, together or not at all, and a registry that cannot be kept is not
	// used: nothing issued into it could be proved.
	keptInside := s.engineKeepsCredentialLogs()
	resp, err := s.KeriDriver.InceptRegistry(issuerRootAID)
	if err == nil && !keptInside {
		err = s.keepAfter(issuerRootAID, resp.SequenceNumber, resp.IxnRawBytesB64, resp.VcpJsonB64)
	}
	if err != nil {
		return "", fmt.Errorf("no registry was made: %w", err)
	}
	return resp.RegistrySaid, nil
}

// signedOnAnotherDevice reports whether a grant of this kind may be left to the
// device that holds the identity's key to sign, rather than refused.
func signedOnAnotherDevice(kind *schemas.AssetGrant) bool {
	return kind == schemas.AIAgentGrant || kind == schemas.AppGrant || kind == schemas.ControllerGrant || kind == schemas.ControllerGrantV11
}

// issueCapabilityGrant issues a capability-grant ACDC (an AI Agent Grant, or an
// App Grant where the asset is an app) from the owner root to the
// asset's AID, persists the credential and its anchoring KEL event (so a verifier
// can resolve the issuer KEL), and returns the grant SAID. Requires the KERI
// driver; on any failure the caller falls back to the stored ceiling.
func (s *CoreServer) issueCapabilityGrant(agent *asset.Asset, by coretypes.Authority) (string, error) {
	agentAID, issuerRootAID := agent.PairwiseAID, agent.DelegatorAID
	capabilities := agent.Capabilities
	if capabilities == nil {
		capabilities = []string{}
	}
	claims := map[string]interface{}{
		"name":         agent.DisplayName,
		"capabilities": capabilities,
	}
	if len(agent.GrantConstraints) > 0 {
		claims["resource_constraints"] = agent.GrantConstraints
	}
	expiry := ""
	if agent.GrantValidUntil != nil {
		expiry = agent.GrantValidUntil.UTC().Format(time.RFC3339)
	}
	// An app's grant is an App Grant, an AI agent's an AI Agent Grant; each
	// withdraws the one it replaces, of its own kind.
	kind, held := capabilityGrantKindOf(agent)
	superseded := s.toWithdrawOf(agentAID, held)
	grantSAID, err := s.issueAssetCredential(kind, agentAID, issuerRootAID, claims, expiry, by)
	if err != nil {
		return "", err
	}
	s.withdrawSuperseded(superseded, grantSAID)
	log.Printf("[mcp] issued capability grant %s to agent %s (%d capabilities)", grantSAID, agentAID, len(capabilities))
	return grantSAID, nil
}

// capabilityGrantKindOf is the kind of grant an asset's capabilities are given
// in, and the schemas of every version of it that may stand for the asset.
func capabilityGrantKindOf(agent *asset.Asset) (*schemas.AssetGrant, []string) {
	if agent.AssetType == "app" {
		return schemas.AppGrant, []string{schemas.AppGrant.Schema.SAID}
	}
	return schemas.AIAgentGrant, capabilityGrantSchemaSAIDs
}

// withdrawSuperseded withdraws the grants a new grant, grantSAID, replaces. A
// re-issue that narrows a ceiling would otherwise leave the wider grant valid
// beside it, and anything checking "does this holder hold a valid grant" would
// find the old one as readily as the new.
//
// If the revocation cannot be written to the registry, the replaced grant is
// still marked unusable here (this identity issued it, and its own record is
// what its gateway reads) and the failure is reported, never skipped. Where the
// key is on another device the withdrawal is asked of it (withdrawCredential).
func (s *CoreServer) withdrawSuperseded(superseded []store.CredentialRecord, grantSAID string) {
	for i := range superseded {
		old := superseded[i]
		if old.SAID == grantSAID {
			continue
		}
		if _, _, err := s.withdrawCredential(&old); err != nil {
			log.Printf("[mcp] grant %s superseded by %s: its revocation was not recorded in the registry (%v); "+
				"it is marked superseded and no longer admits anything here", old.SAID, grantSAID, err)
			if err := s.DataStore.UpdateCredentialStatus(old.SAID, "superseded"); err != nil {
				log.Printf("[mcp] grant %s superseded by %s but not marked so: %v", old.SAID, grantSAID, err)
			}
		}
	}
}

// capabilityGrantsStanding are the grants not withdrawn of kind's own family that
// holder holds, from this identity: what a new one of the kind replaces.
// Nothing for a kind that is not a capability grant.
func (s *CoreServer) capabilityGrantsStanding(kind *schemas.AssetGrant, holder string) []store.CredentialRecord {
	var held []string
	switch kind {
	case schemas.AppGrant:
		held = []string{schemas.AppGrant.Schema.SAID}
	case schemas.AIAgentGrant, schemas.AIAgentGrantV11:
		held = capabilityGrantSchemaSAIDs
	default:
		return nil
	}
	return s.toWithdrawOf(holder, held)
}
