package server

import (
	"sort"
	"time"

	"identity-agent-core/internal/coretypes"
	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// credentialsHeldBy is every stored credential of one schema held by one
// identifier, newest first. issuer, when not empty, keeps only those that
// issuer issued; usableOnly keeps only those whose status still stands.
//
// The one place this question is answered. Picking "the grant an AI agent
// holds" was written four times, each slightly differently — one compared
// issue times as text, which misorders two formats within a second — and a
// difference between copies is how a revoked grant gets found by one of them.
func (s *CoreServer) credentialsHeldBy(holder, schema, issuer string, usableOnly bool) []store.CredentialRecord {
	return s.credentialsOfAnyHeldBy(holder, []string{schema}, issuer, usableOnly)
}

// credentialsOfAnyHeldBy is credentialsHeldBy for a credential that has more
// than one schema version still honoured.
func (s *CoreServer) credentialsOfAnyHeldBy(holder string, schemaSAIDs []string, issuer string, usableOnly bool) []store.CredentialRecord {
	out, _ := s.credentialsOfAnyHeldByOrWhyNot(holder, schemaSAIDs, issuer, usableOnly)
	return out
}

// credentialsOfAnyHeldByOrWhyNot is credentialsOfAnyHeldBy for a caller that
// must tell "none are held" from "the credentials could not be read", because
// it refuses on the second.
func (s *CoreServer) credentialsOfAnyHeldByOrWhyNot(holder string, schemaSAIDs []string, issuer string, usableOnly bool) ([]store.CredentialRecord, error) {
	if holder == "" {
		return nil, nil
	}
	each, err := s.credentialsOfAnyHeldByEachOrWhyNot([]string{holder}, schemaSAIDs, issuer, usableOnly)
	return each[holder], err
}

// credentialsOfAnyHeldByEach is credentialsOfAnyHeldBy for many holders from
// one read of the credential store, by holder. A holder with none is absent.
// What lists many assets asks this, so the store is read once, not once each:
// grants are issued again at each change, so that store only grows.
func (s *CoreServer) credentialsOfAnyHeldByEach(holders []string, schemaSAIDs []string, issuer string, usableOnly bool) map[string][]store.CredentialRecord {
	out, _ := s.credentialsOfAnyHeldByEachOrWhyNot(holders, schemaSAIDs, issuer, usableOnly)
	return out
}

// credentialsOfAnyHeldByEachOrWhyNot is credentialsOfAnyHeldByEach that also
// says when the credentials could not be read, which none being held is not.
func (s *CoreServer) credentialsOfAnyHeldByEachOrWhyNot(holders []string, schemaSAIDs []string, issuer string, usableOnly bool) (map[string][]store.CredentialRecord, error) {
	wanted := map[string]bool{}
	for _, said := range schemaSAIDs {
		if said != "" {
			wanted[said] = true
		}
	}
	asked := map[string]bool{}
	for _, h := range holders {
		if h != "" {
			asked[h] = true
		}
	}
	if s.DataStore == nil || len(asked) == 0 || len(wanted) == 0 {
		return nil, nil
	}
	creds, err := s.DataStore.GetCredentials()
	if err != nil {
		return nil, err
	}
	out := map[string][]store.CredentialRecord{}
	for _, c := range creds {
		if !asked[c.HolderAID] || !wanted[c.SchemaSAID] {
			continue
		}
		if issuer != "" && c.IssuerAID != issuer {
			continue
		}
		if usableOnly && !isUsableStatus(c.Status) {
			continue
		}
		out[c.HolderAID] = append(out[c.HolderAID], c)
	}
	for _, held := range out {
		sort.SliceStable(held, func(i, j int) bool {
			return issuedAt(held[i]).After(issuedAt(held[j]))
		})
	}
	return out, nil
}

// grantsHeldBy is the grants this identity issued to one asset, newest first:
// an AI agent's AI Agent Grants, or an app's App Grants. It answers "what does
// this asset hold", so that revoking or removing the asset can find every grant
// to withdraw. It does not say what a gateway admits; that is
// capabilityGrantSchemaSAIDs, kept apart on purpose.
func (s *CoreServer) grantsHeldBy(agentAID string, usableOnly bool) []store.CredentialRecord {
	return s.credentialsOfAnyHeldBy(agentAID, grantSchemaSAIDsHeld, s.OwnerRootAID(), usableOnly)
}

// grantsHeldByEach is grantsHeldBy for many assets from one read of the
// credential store, by holder identifier.
func (s *CoreServer) grantsHeldByEach(agentAIDs []string, usableOnly bool) map[string][]store.CredentialRecord {
	return s.credentialsOfAnyHeldByEach(agentAIDs, grantSchemaSAIDsHeld, s.OwnerRootAID(), usableOnly)
}

// issuedAt reads a credential's issue time in either format it has been
// stored in: to the second, or fixed-width to the nanosecond. Unreadable sorts
// oldest, so it never outranks a grant whose time is known.
func issuedAt(c store.CredentialRecord) time.Time {
	t, err := time.Parse(time.RFC3339Nano, c.IssuedAt)
	if err != nil {
		return time.Time{}
	}
	return t
}

// capabilityGrantSchemaSAID identifies the AI agent grant schema (see the schema
// package's asset grants). The owner issues an ACDC of this schema to a
// provisioned agent; the endpoint verifies it to prove the agent's authority at
// invoke time.
var capabilityGrantSchemaSAID = schemas.AIAgentGrant.Schema.SAID

// capabilityGrantSchemaSAIDs are every version of the grant schema still
// honoured: the current one, the one before a grant could rest on an AI
// agent body's request, and the first, which grants issued before edges carry.
var capabilityGrantSchemaSAIDs = []string{capabilityGrantSchemaSAID, schemas.AIAgentGrantV11.Schema.SAID, schemas.AIAgentGrantV1.Schema.SAID}

// grantSchemaSAIDsHeld are the schemas of every grant an asset can hold from
// this identity, whether or not a gateway admits it yet: those admitted, and
// the App Grant. Looking a grant up is not admitting it.
var grantSchemaSAIDsHeld = append(append([]string{}, capabilityGrantSchemaSAIDs...), schemas.AppGrant.Schema.SAID)

// OwnerRootAID returns the owner's root AID (the delegator every provisioned agent
// chains to), or "" if no identity is established. Exported for overlay governance.
func (s *CoreServer) OwnerRootAID() string {
	if s.DataStore == nil {
		return ""
	}
	id, err := s.DataStore.GetIdentity()
	if err != nil || id == nil {
		return ""
	}
	return id.AID
}

// HoldsValidCredential reports whether aid holds an unrevoked credential of the given
// schema (and, when issuer != "", from that issuer). Exported so an overlay's
// credential-gated access policy can consult it. Trusts the stored credential's status
// (sound for credentials this agent issued; verifying a foreign-issuer presented
// credential is a separate extension).
func (s *CoreServer) HoldsValidCredential(aid, schema, issuer string) bool {
	return len(s.credentialsHeldBy(aid, schema, issuer, true)) > 0
}

// findCapabilityGrant returns the newest usable capability-grant credential held by aid.
func (s *CoreServer) findCapabilityGrant(aid string) *coretypes.GrantRef {
	held := s.grantsHeldBy(aid, true)
	if len(held) == 0 {
		return nil
	}
	return &coretypes.GrantRef{SAID: held[0].SAID}
}
