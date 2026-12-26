package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"identity-agent-core/authorisation"
	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// GET /api/grants/to-look-through is for the owner alone, and changes nothing:
// what is on record here of the grants and bodies an owner may want to go
// through one by one.
//
//   - No registry: each asset credential whose record names none, a computer's
//     Controller Grant too. None is issued that way. Nobody can tell from
//     what is kept who asked for one.
//   - Not issued: each grant or body of an AI agent or an app whose record names a
//     registry and that no log kept here shows as issued, and each credential only
//     the owner has issued whose record says it stands and that no log shows.
//   - Asked for by a computer: each AI agent's or app's grant that carries the
//     request of a computer the owner authorized, with what it gives, those
//     with something only the owner gives first.
//   - Asked for by an AI agent: each AI agent's grant that carries the request
//     of the AI agent that created it, in the same order.
//
// Everything else of the asset template is counted, so that no part is read as
// all there is: a grant that carries no request at all names nobody, and what is
// in none of the parts is counted by what it is (NotListed).

const (
	noRegistrySays = "Who asked for these can't be told: nothing kept here says it. An AI agent's or an app's is not in force here. " +
		"A computer's doesn't decide whether the computer is let in; your list of computers does."
	notIssuedSays = "No log kept here shows that these were issued as their records have them, so they are not in force here. " +
		"Check whether you gave each one, and give it again if you still want it."
	askedByAComputerSays = "Each of these carries the request of a computer you authorized. Those that give something only you may give come first."
	askedByAnAIAgentSays = "Each of these is an AI agent that another of your AI agents created. Those that give something only you may give come first. " +
		"Look at the AI agent that asked as well: what it may do is in its own grant."
)

// What NotListed counts by, beside a schema's name.
const (
	askedByTheOwner      = "asked for by the owner"
	contentsNotRead      = "contents that can't be read"
	requestOfAnotherKind = "a request of the kind "
)

// aGrantToLookThrough is one credential, as its record and its contents say.
type aGrantToLookThrough struct {
	SAID     string `json:"said"`
	Kind     string `json:"kind"`
	Holder   string `json:"holder"`
	Name     string `json:"name,omitempty"`
	IssuedAt string `json:"issued_at"`
	Status   string `json:"status"`
	InForce  bool   `json:"in_force"`
	// Gives and Limits are the capabilities it names and their limits.
	Gives  []string    `json:"gives,omitempty"`
	Limits interface{} `json:"limits,omitempty"`
	// OnlyTheOwnerGives are those of Gives a computer may not add.
	OnlyTheOwnerGives []string `json:"only_the_owner_gives,omitempty"`
	// Computer is who signed the request, by identifier and by the name on the
	// Controller Grant it rests on, and RequestKept whether the request's own
	// body is kept here as well.
	Computer     string `json:"computer,omitempty"`
	ComputerName string `json:"computer_name,omitempty"`
	RequestKept  bool   `json:"request_kept,omitempty"`
	// AIAgent is the AI agent that asked, by identifier and by the name on the
	// grant its request rests on. Empty where that grant is not on record here.
	AIAgent     string `json:"ai_agent,omitempty"`
	AIAgentName string `json:"ai_agent_name,omitempty"`
}

type grantsToLookThrough struct {
	NoRegistry       partToLookThrough `json:"no_registry"`
	NotIssued        partToLookThrough `json:"not_issued"`
	AskedByAComputer partToLookThrough `json:"asked_by_a_computer"`
	AskedByAnAIAgent partToLookThrough `json:"asked_by_an_ai_agent"`
	// NamesNobody counts the grants in a registry that carry no request.
	NamesNobody int `json:"names_nobody"`
	// NotListed counts, by what they are, those in a registry that are in no
	// part: bodies and computers' grants by their schema's name, grants the owner
	// asked for, those whose contents can't be read, and those whose request is of
	// a kind not known here, by that kind.
	NotListed map[string]int `json:"not_listed"`
}

type partToLookThrough struct {
	Says   string                `json:"says"`
	Grants []aGrantToLookThrough `json:"grants"`
}

// handleGrantsToLookThrough answers the owner. The gate refuses a computer
// before this (controllerOwnerOnly); anybody else is refused here.
func (s *CoreServer) handleGrantsToLookThrough(w http.ResponseWriter, r *http.Request) {
	if !theGateAdmittedTheOwner(r) {
		denyAuthorizationBecause(w, reasonOwnerOnly, "only the owner may read which grants there are to look through")
		return
	}
	creds, err := s.DataStore.GetCredentials()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "The grants could not be read", err.Error())
		return
	}
	jsonreply.Write(w, http.StatusOK, s.grantsToLookThrough(creds))
}

func (s *CoreServer) grantsToLookThrough(creds []store.CredentialRecord) grantsToLookThrough {
	out := grantsToLookThrough{
		NoRegistry:       partToLookThrough{Says: noRegistrySays, Grants: []aGrantToLookThrough{}},
		NotIssued:        partToLookThrough{Says: notIssuedSays, Grants: []aGrantToLookThrough{}},
		AskedByAComputer: partToLookThrough{Says: askedByAComputerSays, Grants: []aGrantToLookThrough{}},
		AskedByAnAIAgent: partToLookThrough{Says: askedByAnAIAgentSays, Grants: []aGrantToLookThrough{}},
		NotListed:        map[string]int{},
	}
	own := s.OwnerRootAID()
	bySAID := map[string]store.CredentialRecord{}
	for _, c := range creds {
		bySAID[c.SAID] = c
	}
	// Newest first; the sort below keeps that order within each half.
	slices.SortStableFunc(creds, func(a, b store.CredentialRecord) int { return issuedAt(b).Compare(issuedAt(a)) })
	logs := map[string]*issuersKeyLog{}
	for _, c := range creds {
		if isOnlyTheOwners(c) {
			if isUsableStatus(c.Status) && s.wasNeverIssued(c, logs) {
				g, _, _, _ := whatAGrantSays(c)
				out.NotIssued.Grants = append(out.NotIssued.Grants, g)
			}
			continue
		}
		if c.IssuerAID != own || !schemas.IsAssetCredential(c.SchemaSAID) {
			continue
		}
		g, request, restsOn, read := whatAGrantSays(c)
		g.InForce = s.isInForceBy(c, logs)
		_, g.RequestKept, _ = s.DataStore.GetCredentialRequestBody(c.SAID)
		if c.RegistrySAID == "" {
			out.NoRegistry.Grants = append(out.NoRegistry.Grants, g)
			continue
		}
		if s.wasNeverIssued(c, logs) {
			out.NotIssued.Grants = append(out.NotIssued.Grants, g)
			continue
		}
		if !slices.Contains(grantSchemaSAIDsHeld, c.SchemaSAID) {
			out.NotListed[g.Kind]++
			continue
		}
		if !read {
			out.NotListed[contentsNotRead]++
			continue
		}
		switch request.Kind {
		case "":
			out.NamesNobody++
		case "owner":
			out.NotListed[askedByTheOwner]++
		case authorisation.KindAIAgentBody:
			if its, ok := bySAID[restsOn]; ok {
				g.AIAgent = its.HolderAID
				g.AIAgentName, _ = credentialAttributes(&its)["name"].(string)
			}
			out.AskedByAnAIAgent.Grants = append(out.AskedByAnAIAgent.Grants, g)
		case "controller":
			g.Computer = request.Signer
			if its, ok := bySAID[restsOn]; ok {
				g.ComputerName = labelOfGrant(its)
			}
			out.AskedByAComputer.Grants = append(out.AskedByAComputer.Grants, g)
		default:
			out.NotListed[requestOfAnotherKind+strconv.Quote(request.Kind)]++
		}
	}
	for _, part := range [][]aGrantToLookThrough{out.AskedByAComputer.Grants, out.AskedByAnAIAgent.Grants} {
		slices.SortStableFunc(part, func(a, b aGrantToLookThrough) int {
			return min(len(b.OnlyTheOwnerGives), 1) - min(len(a.OnlyTheOwnerGives), 1)
		})
	}
	return out
}

type whoAskedForAGrant struct{ Kind, Signer string }

// whatAGrantSays reads a credential's contents: what it gives, the request it
// carries, and the grant that request rests on. read is false where they cannot
// be read.
func whatAGrantSays(c store.CredentialRecord) (g aGrantToLookThrough, request whoAskedForAGrant, restsOn string, read bool) {
	g = aGrantToLookThrough{SAID: c.SAID, Kind: c.SchemaSAID, Holder: c.HolderAID, IssuedAt: c.IssuedAt, Status: c.Status}
	if known := schemas.Get(c.SchemaSAID); known != nil {
		g.Kind = known.Name
	}
	raw, err := base64.StdEncoding.DecodeString(c.AcdcJson)
	if err != nil {
		return g, request, "", false
	}
	var acdc struct {
		A struct {
			Name         string            `json:"name"`
			Capabilities []string          `json:"capabilities"`
			Limits       interface{}       `json:"resource_constraints"`
			Request      whoAskedForAGrant `json:"request"`
		} `json:"a"`
		E struct {
			AuthorisedBy struct {
				N string `json:"n"`
			} `json:"authorised_by"`
		} `json:"e"`
	}
	if json.Unmarshal(raw, &acdc) != nil {
		return g, request, "", false
	}
	g.Name, g.Gives, g.Limits = acdc.A.Name, acdc.A.Capabilities, acdc.A.Limits
	for _, c := range g.Gives {
		if onlyTheOwnerGives(c) {
			g.OnlyTheOwnerGives = append(g.OnlyTheOwnerGives, c)
		}
	}
	return g, acdc.A.Request, acdc.E.AuthorisedBy.N, true
}

// onlyTheOwnerGives reports whether a capability is one to look at first: a
// scope at an app ("app:ASSET:SCOPE") beyond reading and writing, and providing
// machines to AI agents. It only orders this list. Whether a change is refused
// is decided where grants are changed.
func onlyTheOwnerGives(capability string) bool {
	if capability == "agent.machine.provide" {
		return true
	}
	parts := strings.SplitN(capability, ":", 3)
	return len(parts) == 3 && parts[0] == "app" && parts[2] != "read" && parts[2] != "write"
}
