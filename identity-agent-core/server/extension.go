package server

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/asset"
	"identity-agent-core/internal/keyevent"
	"identity-agent-core/login"
)

// This file is the core's OVERLAY EXTENSION SURFACE. It carries no business
// logic of its own — it defines the seams an overlay (or a third-party agent)
// uses to add its side of an action without forking core: a membership-gate
// resolver registry, a router-mount hook, and a couple of read/mint accessors.
// The core ships no overlays; these are inert until something registers.
//
// Add-ons, the parts not every Identity Agent needs, plug into the same core
// through RegisterAddon (add_ons.go): an app includes one by importing its
// package, and an overlay registers its own the same way.
//
// These seams are opt-in: an overlay that registers nothing simply gets core
// behaviour. There is one that is NOT optional and therefore does not live
// here — identity-agent-core/volume.Handle, which an overlay must call before
// starting its server. It sits outside this file because it runs before a
// server exists, and an overlay that skips it produces an instance whose data
// volume is never encrypted. Named here so this file remains a complete index
// of what an overlay has to think about.

// MembershipResolver decides whether a pairwise AID is admitted to an asset
// whose EnrollmentPolicy.MembershipSource names this resolver. This is how an
// org agent gates login on its own roster — e.g. an "employees" resolver that
// admits only active employees — while the interoperability contract (present an
// anchored pairwise, the challenge/response) stays in core.
type MembershipResolver interface {
	// Admit reports whether pairwiseAID may access assetID; reason is a
	// human-readable denial message when ok is false.
	Admit(pairwiseAID, assetID string) (ok bool, reason string)
}

// MemberInfoResolver is an OPTIONAL companion interface a MembershipResolver
// may also implement to describe an admitted member — e.g. {"role": "Editor",
// "display_name": "Ada"}. When present, the info rides the login result to the
// relying party, so the RP never needs to query org-internal rosters: the
// membership source that admitted the identity is also the authority on who it
// admitted.
type MemberInfoResolver interface {
	MemberInfo(pairwiseAID, assetID string) (info map[string]string, ok bool)
}

var membershipResolvers = map[string]MembershipResolver{}

// RegisterMembershipResolver registers r as the resolver for policies whose
// MembershipSource == source (e.g. "employees"). Call during startup, before
// serving; not safe for concurrent registration.
func RegisterMembershipResolver(source string, r MembershipResolver) {
	membershipResolvers[source] = r
}

func membershipResolverFor(source string) MembershipResolver {
	return membershipResolvers[source]
}

// HasMembershipResolver reports whether a resolver is registered for source. An
// add-on linked into this Identity Agent that makes assets asks it before naming
// a membership source in an asset's policy, so it names only a source this
// Identity Agent can answer for: a source with no resolver fails closed, and a
// policy naming one admits nobody.
func HasMembershipResolver(source string) bool {
	return membershipResolverFor(source) != nil
}

// AssetStore returns the core asset store (assets + members). Overlays read it to
// resolve site AIDs / assets; they keep their own stores for org-specific rosters.
func (s *CoreServer) AssetStore() *asset.Store {
	if s.assetHandler == nil {
		return nil
	}
	return s.assetHandler.Store
}

// MintPairwise mints a fresh pairwise identifier for one use and returns it,
// its introduction address, and a signer that signs one message as it. Code
// linked into this Identity Agent uses it to sign one request in a ceremony of
// its own.
//
// No seed or private key leaves the core: the identifier's key is made from 32
// random bytes, of which only the digest is kept, and the signer signs once and
// then forgets the key. It refuses a message that reads as a key event, so
// nothing signed through it can be taken for an event of the identifier's own
// log (ADR-089 Amendment 1).
func (s *CoreServer) MintPairwise(name string) (aid, oobi string, signer OneUseSigner, err error) {
	aid, oobi, seed, err := s.mintPairwise(name)
	if err != nil {
		return "", "", nil, err
	}
	return aid, oobi, &oneUseSigner{seed: seed}, nil
}

// OneUseSigner signs one message as a pairwise identifier MintPairwise made.
type OneUseSigner interface {
	// SignString signs message and returns the signature as login.SignString
	// gives it. A second call, or a message that reads as a key event, is
	// refused.
	SignString(message string) (string, error)
}

type oneUseSigner struct {
	mu   sync.Mutex
	seed []byte
}

func (o *oneUseSigner) SignString(message string) (string, error) {
	if keyevent.ReadsAsOne([]byte(message)) {
		return "", fmt.Errorf("a one-use pairwise identifier signs no key event")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.seed == nil {
		return "", fmt.Errorf("this pairwise identifier has signed once already, and signs nothing more")
	}
	defer func() { clear(o.seed); o.seed = nil }()
	return login.SignString(message, o.seed)
}

// PublicURL resolves the agent's externally reachable base URL for a request —
// overlays use it to build OOBIs / redeem URLs in their responses.
func (s *CoreServer) PublicURL(r *http.Request) string {
	return s.getPublicURL(r)
}

// MountExtraRoutes registers fn to add routes under the core's /api router. Call
// during startup, before serving; fn runs inside the /api chi.Route group, so an
// overlay can add its own endpoints.
func (s *CoreServer) MountExtraRoutes(fn func(chi.Router)) {
	s.extraRoutes = append(s.extraRoutes, fn)
}

// SignAsk signs an Ask an overlay mints, with seed, exactly as the core signs
// its own (signAsk): the Ask's bytes with "sig" added, or an error and no Ask.
// An overlay never adds the signature itself, so none can serve an Ask unsigned
// because adding it failed.
func SignAsk(unsigned, seed []byte) ([]byte, error) { return signAsk(unsigned, seed) }

// SignAskWith signs an Ask with a key the caller does not hold as bytes: sign
// is given the Ask's canonical body (login.CanonicalAskBody) and returns the
// qb64 signature over it. The Ask comes back signed, or not at all.
func SignAskWith(unsigned []byte, sign func(canonical string) (string, error)) ([]byte, error) {
	canonical, err := login.CanonicalAskBody(unsigned)
	if err != nil {
		return nil, err
	}
	sig, err := sign(string(canonical))
	if err != nil {
		return nil, err
	}
	return injectSig(unsigned, sig)
}

// WhereAnOwnersDeviceAnswers is the address an Ask an overlay mints names for
// the device that scans it, found as the core finds it for its own Asks
// (whereAnOwnersDeviceAnswers).
func (s *CoreServer) WhereAnOwnersDeviceAnswers(r *http.Request) string {
	return s.whereAnOwnersDeviceAnswers(r)
}

// StoreAsk registers a pre-built, signed Ask under token so the core serves it at
// the canonical /i/{token} URL — the same fetch path every scanner already uses
// for core-minted Asks. An overlay that originates its own Asks (e.g. a QR a
// counterpart agent mints for someone to scan) calls this instead of hosting a
// separate route, so its Asks are indistinguishable to scanners from core ones.
func StoreAsk(token string, ask []byte) {
	mintedAsks.Lock()
	mintedAsks.m[token] = ask
	mintedAsks.Unlock()
}

// OpenExtraRoutes declares routes an overlay mounts (MountExtraRoutes) that a
// caller who is not the owner may reach, each with the reason it is open. Keyed
// "METHOD /chi/pattern" with the full path, /api included, like the core's own
// table. Everything an overlay mounts is owner-only unless named here, and only
// a route the overlay itself mounts may be named: Start refuses an entry nothing
// mounts, because that opens nothing and answers 403 before the handler runs.
func (s *CoreServer) OpenExtraRoutes(routes map[string]string) {
	if s.extraOpen == nil {
		s.extraOpen = map[string]string{}
	}
	for k, why := range routes {
		s.extraOpen[k] = why
	}
}

// extraOpenNotMounted lists the entries of OpenExtraRoutes that the overlays'
// routes do not include, or that carry no reason.
func (s *CoreServer) extraOpenNotMounted() []string {
	if len(s.extraOpen) == 0 {
		return nil
	}
	r := chi.NewRouter()
	r.Route("/api", func(r chi.Router) {
		for _, fn := range s.extraRoutes {
			fn(r)
		}
	})
	mounted := routesIn(r)
	var out []string
	for k, why := range s.extraOpen {
		if !mounted[k] || strings.TrimSpace(why) == "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Handler is the whole router the server serves, the access gate included, for
// an overlay to test its routes through the same path a request takes. Routes
// registered with MountExtraRoutes after the first call are not in the router a
// caller already holds.
func (s *CoreServer) Handler() http.Handler { return s.buildRouter() }
