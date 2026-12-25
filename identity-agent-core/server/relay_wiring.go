package server

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	keri "github.com/grapeid/keri-go"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/relayproto"

	"identity-agent-core/internal/backoff"
	"identity-agent-core/keyderivation"
	"identity-agent-core/recovery"
	"identity-agent-core/relay"
)

// Wiring a relay in (ADR-048).
//
// A relay is how an Identity Agent that only dials out stays reachable at an
// address it can hand out and expect to still work later. It opens one session
// to the relay, admitted on a signature by a pairwise enrolment identifier, and
// the relay passes requests for its address down that session.
//
// The address is public (one stable address anybody may find) or private (an
// unlinkable address for relationships). Which is the identity's choice, made
// by the ingress mode. Each mode has its own enrolment identifier, minted for
// that relay alone, so a relay never learns the root identity, and a public
// address and the private ones are never tied together by their enrolment.

// relayKind is what differs between a public and a private relay.
type relayKind struct {
	mode relayproto.Mode
	// name prefixes the engine's name for the enrolment identifier.
	name string
	// record is the file the enrolment is remembered in.
	record string
	// env is the environment variable naming the operator when settings do not.
	env string
}

var (
	privateRelay = relayKind{mode: relayproto.ModePrivate, name: "relay",
		record: relayEnrollmentFileName, env: "RELAY_BASE_URL"}
	publicRelay = relayKind{mode: relayproto.ModePublic, name: "relay-public",
		record: publicRelayEnrollmentFileName, env: "PUBLIC_RELAY_BASE_URL"}
)

// relayEnrollmentSigner signs allocate and release requests with the pairwise
// enrolment key, as a plain Ed25519 signature over relayproto.CanonicalBody
// (ADR-049).
type relayEnrollmentSigner struct {
	// seed is the 32-byte Ed25519 seed for the enrolment identifier, never the
	// root seed.
	seed []byte
}

func (rs *relayEnrollmentSigner) SignCanonical(enrollmentAID string, body map[string]interface{}) (string, error) {
	canon, err := relayproto.CanonicalBody(body)
	if err != nil {
		return "", err
	}
	if len(rs.seed) != ed25519.SeedSize {
		return "", fmt.Errorf("relay enrolment key is %d bytes, expected an Ed25519 seed", len(rs.seed))
	}
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(rs.seed), canon)), nil
}

// relayBaseURL is the private relay this Identity Agent enrols with, or empty.
func (s *CoreServer) relayBaseURL() string { return s.relayOperator(privateRelay) }

// relayOperator is the relay configured for kind: the persisted setting first,
// then the environment. The open-source core bundles no operator.
func (s *CoreServer) relayOperator(kind relayKind) string {
	if s.DataStore != nil {
		if saved, err := s.DataStore.GetSettings(); err == nil && saved != nil {
			v := saved.RelayOperator
			if kind.mode == relayproto.ModePublic {
				v = saved.PublicRelayOperator
			}
			if strings.TrimSpace(v) != "" {
				return strings.TrimRight(strings.TrimSpace(v), "/")
			}
		}
	}
	return strings.TrimRight(strings.TrimSpace(os.Getenv(kind.env)), "/")
}

// publicRelayName is the name asked for at the public relay, if any.
func (s *CoreServer) publicRelayName() string {
	if s.DataStore != nil {
		if saved, err := s.DataStore.GetSettings(); err == nil && saved != nil {
			return strings.TrimSpace(saved.PublicRelayName)
		}
	}
	return ""
}

// unclaimed reports whether this Identity Agent holds no identity yet.
func (s *CoreServer) unclaimed() bool {
	if s.DataStore == nil {
		return true
	}
	id, err := s.DataStore.GetIdentity()
	return err == nil && (id == nil || id.AID == "")
}

// relayEnrolment is what a relay session is made from: the enrolment
// identifier, its signed key log and its key.
type relayEnrolment struct {
	record storedRelayEnrollment
	seed   []byte
	kel    []byte
}

// loadRelayEnrolment reuses the enrolment recorded for this operator, or mints
// one. Reusing it is what keeps the address stable across restarts: the relay
// knows the address by the enrolment identifier.
//
// The enrolment key derives from the root seed, which is read here and never
// made: a relay is not a reason to make a seed. Where none is stored there is
// no enrolment, and the relay waits (errRelayWaits). A machine that waits to
// be owned made its seed at its first start, so it enrols at once and can be
// reached to be owned. A person's device also waits until it holds an
// identity, and while a recovery onto it is not yet live: until then nothing
// is made from its seed that anybody could be given, and a recovered identity
// does not answer at its address before its witnesses hold its rotation.
//
// While a restore that replaced a machine's own seed can still be put back,
// the enrolment that seed made is the one used: it was set aside with its
// key, and the machine stays reachable where its owner expects it until the
// restore is live (a_restore_replaces_a_machines_own_seed.go).
//
// One at a time (relayEnrolMu): two relay starts that both found no enrolment
// recorded would each make one, and the record would be left naming the one
// that is not running.
func (s *CoreServer) loadRelayEnrolment(kind relayKind, base string) (*relayEnrolment, error) {
	s.relayEnrolMu.Lock()
	defer s.relayEnrolMu.Unlock()
	if e := s.theRelayEnrolmentSetAside(kind, base); e != nil {
		log.Printf("[relay] using the %s enrolment a restore set aside (%s) until that restore is live or put back", kind.mode, e.record.AID)
		return e, nil
	}
	if s.isAPersonsDevice() {
		if s.unclaimed() {
			return nil, fmt.Errorf("%w: this device holds no identity yet", errRelayWaits)
		}
		if s.aRecoveryIsNotYetLive() {
			return nil, fmt.Errorf("%w: a recovery onto this device is not yet live", errRelayWaits)
		}
	}
	rootSeed, err := storedRootSeed(s.DataDir)
	if isNoRootSeed(err) && s.unclaimed() {
		// Nothing is wrong: this core holds neither a seed nor an identity
		// (a front end only, or a machine that could not make its seed yet).
		return nil, fmt.Errorf("%w: %w", errRelayWaits, err)
	}
	if err != nil {
		return nil, fmt.Errorf("no root seed to derive an enrolment key from: %w", err)
	}
	if stored, found, lerr := loadRelayEnrollment(s.DataDir, kind.record); lerr != nil {
		log.Printf("[relay] the recorded %s enrolment could not be read (%v); enrolling again, "+
			"which may change this Identity Agent's %s address", kind.mode, lerr, kind.mode)
	} else if found && sameRelay(stored.BaseURL, base) {
		if e, rerr := s.reuseRelayEnrolment(rootSeed, stored); rerr == nil {
			log.Printf("[relay] reusing the %s enrolment recorded for %s (%s)", kind.mode, base, stored.AID)
			return e, nil
		} else if errors.Is(rerr, keyderivation.ErrEarlierScheme) {
			// Enrolling again would give this Identity Agent another address
			// at the relay without a word to anybody it gave the old one to.
			// State from before this key design is not supported: the
			// Identity Agent is founded again (ADR-089 Amendment 1).
			return nil, fmt.Errorf("the recorded %s enrolment is not used, and no other is made in its place: %w",
				kind.mode, rerr)
		} else {
			log.Printf("[relay] the recorded %s enrolment cannot be used (%v); enrolling again, "+
				"which may change this Identity Agent's %s address", kind.mode, rerr, kind.mode)
		}
	}

	if s.KeriDriver == nil {
		return nil, fmt.Errorf("no KERI engine to mint an enrolment identifier with")
	}
	// The key is the key derivation contract's: purpose 4, from the relay's
	// address in its one form, so the words alone make it again; instance 0,
	// the address this Identity Agent has always had there. A relay whose
	// address has no one form (http, as in development) cannot be named that
	// way, so its key is made from 32 random bytes kept in the record instead.
	m := pairwiseMint{name: kind.name}
	rec := storedRelayEnrollment{BaseURL: base, Scheme: 1}
	if form, ferr := relayOneForm(base); ferr == nil {
		m.purpose, m.context = keyderivation.RelayEnrolment, []byte(string(kind.mode)+":"+form)
		rec.Purpose, rec.Context = int(keyderivation.RelayEnrolment), string(m.context)
	} else {
		m.purpose, rec.Purpose = keyderivation.Contact, int(keyderivation.Contact)
		log.Printf("[relay] %s is not a relay address in its one form (%v), so its enrolment key is made "+
			"from random bytes kept with it, and is not made again from the recovery phrase", base, ferr)
	}
	// The record is written before the identifier is published: a record that
	// cannot be kept refuses the enrolment rather than serving an address no
	// restart will find again.
	m.keep = func(aid string, context []byte) error {
		rec.AID = aid
		if rec.Purpose == int(keyderivation.Contact) {
			rec.KeyBytesB64 = base64.StdEncoding.EncodeToString(context)
		}
		return saveRelayEnrollment(s.DataDir, kind.record, rec)
	}
	aid, _, key, err := s.foundPairwise(m)
	if err != nil {
		return nil, fmt.Errorf("mint an enrolment identifier: %w", err)
	}
	seed := key.Seed()
	pubB64, ok := s.getPairwiseKey(aid)
	if !ok {
		pubB64 = base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	}
	rec.PublicKey = pubB64
	if kel, ok := s.getPairwiseKEL(aid); ok {
		rec.KEL = kel
	}
	stream, err := signedInceptionKEL(aid, rec.KEL, seed)
	if err != nil {
		return nil, fmt.Errorf("produce the enrolment identifier's key log: %w", err)
	}
	if serr := saveRelayEnrollment(s.DataDir, kind.record, rec); serr != nil {
		return nil, fmt.Errorf("could not record the %s enrolment, so it is not used: %w", kind.mode, serr)
	}
	return &relayEnrolment{record: rec, seed: seed, kel: stream}, nil
}

// relayOneForm is a relay's address in the one form the key derivation
// contract names it by (keyderivation, purpose 4): https, the host in lower
// case, a port only where it is not 443, and nothing else. An
// address that has no such form, such as one served over http, is refused.
func relayOneForm(base string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil {
		return "", err
	}
	if u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") || u.Opaque != "" {
		return "", fmt.Errorf("relay_not_its_one_form: a relay's address is https://, a host and a port only")
	}
	// A host that is not plain ASCII labels has no one form here; the check
	// below refuses it.
	form := "https://" + strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if port := u.Port(); port != "" && port != "443" {
		form += ":" + port
	}
	if err := keyderivation.Check(keyderivation.RelayEnrolment, 0, []byte("private:"+form), keyderivation.Ed25519, 0); err != nil {
		return "", err
	}
	return form, nil
}

// sameRelay says whether two spellings of a relay's address are one address:
// equal as written, or equal in their one form.
func sameRelay(a, b string) bool {
	if strings.TrimRight(a, "/") == strings.TrimRight(b, "/") {
		return true
	}
	fa, ea := relayOneForm(a)
	fb, eb := relayOneForm(b)
	return ea == nil && eb == nil && fa == fb
}

// relayEnrolmentSeed re-derives the seed of a recorded enrolment's key, made
// by the key derivation contract (scheme 1). Nothing about it is stored but what the record
// says it was made from.
func relayEnrolmentSeed(rootSeed []byte, stored *storedRelayEnrollment) ([]byte, error) {
	if err := keyderivation.CheckScheme(stored.Scheme); err != nil {
		return nil, fmt.Errorf("the %s enrolment is refused: %w", stored.AID, err)
	}
	var context []byte
	switch keyderivation.Purpose(stored.Purpose) {
	case keyderivation.RelayEnrolment:
		context = []byte(stored.Context)
	case keyderivation.Contact:
		b, err := base64.StdEncoding.DecodeString(stored.KeyBytesB64)
		if err != nil {
			return nil, fmt.Errorf("the %s enrolment's bytes are unreadable: %w", stored.AID, err)
		}
		context = b
	default:
		return nil, fmt.Errorf("the %s enrolment names purpose %d, which no enrolment is made under", stored.AID, stored.Purpose)
	}
	key, err := keyderivation.Ed25519Key(rootSeed, keyderivation.Purpose(stored.Purpose), stored.Instance, context, 0)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), key.Seed()...), nil
}

// errRelayWaits is why no relay enrolment is made yet: nothing is wrong, and
// the relay is started once what it waits for is there.
var errRelayWaits = errors.New("the relay waits")

// theRelayNoLongerWaits starts the relay once an identity has been recorded
// or a recovery has gone live, where the relay was waiting for that. It does
// nothing where a relay is already running or this core is not.
func (s *CoreServer) theRelayNoLongerWaits() {
	s.mu.Lock()
	waiting := s.running && s.RelayManager == nil && s.relayFailure != nil && s.relayFailure.code == "waiting"
	s.mu.Unlock()
	if !waiting {
		return
	}
	s.runSeedWork(func(ctx context.Context, _ <-chan struct{}) { s.startRelayUnder(ctx) })
}

// aRecoveryIsNotYetLive reports whether a recovery has begun restoring onto
// this device and has not finished.
func (s *CoreServer) aRecoveryIsNotYetLive() bool {
	for _, sess := range s.recoveryService().InProgress() {
		if sess.Stage != "" || sess.State == recovery.SessionActivating {
			return true
		}
	}
	return false
}

// reuseRelayEnrolment rebuilds an enrolment from its record. The key is
// re-derived from the root seed, never stored, and is checked against the key
// recorded: a root seed that changed since would otherwise sign as an
// identifier whose log names a different key, and every admission would fail
// with no explanation.
func (s *CoreServer) reuseRelayEnrolment(rootSeed []byte, stored *storedRelayEnrollment) (*relayEnrolment, error) {
	seed, err := relayEnrolmentSeed(rootSeed, stored)
	if err != nil {
		return nil, fmt.Errorf("re-derive the enrolment key: %w", err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if stored.PublicKey != "" && stored.PublicKey != pubB64 {
		return nil, fmt.Errorf("the key re-derived from this root seed is not the one %s was made with", stored.AID)
	}
	stream, err := signedInceptionKEL(stored.AID, stored.KEL, seed)
	if err != nil {
		return nil, fmt.Errorf("produce %s's key log: %w", stored.AID, err)
	}
	// Put back what makes the identifier resolvable after a restart.
	s.registerPairwiseKey(stored.AID, pubB64)
	if len(stored.KEL) > 0 {
		s.registerPairwiseKEL(stored.AID, stored.KEL)
	}
	return &relayEnrolment{record: *stored, seed: seed, kel: stream}, nil
}

// arrivedByRelay reports whether r reached this Identity Agent through a
// relay. An address at a relay carries the protocol and never a page, so
// nothing that answers in HTML answers it.
func arrivedByRelay(r *http.Request) bool {
	_, ok := relayproto.PreambleFrom(r.Context())
	return ok
}

// privateAddressMayReach is this Identity Agent's own rule for a request that
// arrived on a private address (ADR-048 §6). The relay applies a rule too, but
// a relay is not trusted to decide what reaches the Identity Agent.
func (s *CoreServer) privateAddressMayReach(r *http.Request) bool {
	if r.Header.Get("Upgrade") != "" {
		return false
	}
	if r.URL.RawPath != "" && r.URL.RawPath != r.URL.Path {
		return false
	}
	method := r.Method
	probe := r
	if method == http.MethodHead {
		method = http.MethodGet
		probe = r.Clone(r.Context())
		probe.Method = http.MethodGet
	}
	// TestEveryRelationshipRouteIsPublic holds that each of these is a public
	// route, so a private address never reaches more than a stranger may.
	return relayproto.IsPrivateRoute(method + " " + matchedRoutePattern(s.router, probe))
}

// startRelay brings up the relay the ingress mode calls for, if one is
// configured, and keeps trying until it is reached.
//
// It runs in its own goroutine off Start: the local server must not wait on the
// network.
func (s *CoreServer) startRelay() { s.startRelayUnder(s.backgroundContext()) }

// startRelayUnder is startRelay with a parent context of the caller's: the
// work that needs the identity's key passes its own, so a relay begun after a
// lock has ended that work is born cancelled and installs nothing.
func (s *CoreServer) startRelayUnder(parent context.Context) {
	ctx, gen := s.nextRelayGenerationUnder(parent)
	s.runRelay(ctx, gen)
}

// relayRetryWait is the first wait before trying an unreachable relay again;
// it doubles up to five minutes.
var relayRetryWait = settingOf(5 * time.Second)

// relayRetryLongest is the longest wait between tries.
const relayRetryLongest = 5 * time.Minute

// relayStartWait is the wait after attempt failed tries to start the relay
// manager (0 first): relayRetryWait, doubling to relayRetryLongest.
func relayStartWait(attempt int) time.Duration {
	return backoff.Wait(relayRetryWait.get(), relayRetryLongest, attempt)
}

// relayFailure is why a relay generation has no relay: what a screen shows
// when there is nothing running to ask.
type relayFailure struct {
	gen          int
	code, reason string
}

// nextRelayGeneration ends whatever relay start or relay is running, and
// begins a new generation with its own context. Anything the old generation
// is still doing is cancelled, and it can install nothing.
func (s *CoreServer) nextRelayGeneration() (context.Context, int) {
	return s.nextRelayGenerationUnder(s.backgroundContext())
}

func (s *CoreServer) nextRelayGenerationUnder(parent context.Context) (context.Context, int) {
	ctx, cancel := context.WithCancel(parent)
	s.mu.Lock()
	if s.relayCancel != nil {
		s.relayCancel()
	}
	s.relayGen++
	gen := s.relayGen
	s.relayCancel = cancel
	s.relayFailure = nil
	old := s.RelayManager
	s.RelayManager = nil
	if s.EndpointService != nil {
		s.EndpointService.SetRelayManager(nil)
	}
	s.mu.Unlock()
	if old != nil {
		old.Stop()
	}
	return ctx, gen
}

// relayGaveUp records why generation gen has no relay, if it is still the
// current one.
func (s *CoreServer) relayGaveUp(gen int, code, reason string) {
	log.Printf("[relay] not brought up: %s", reason)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.relayGen == gen {
		s.relayFailure = &relayFailure{gen: gen, code: code, reason: reason}
	}
}

// runRelay brings up generation gen's relay. If a newer generation begins
// while it is still enrolling, ctx is cancelled and it installs nothing.
func (s *CoreServer) runRelay(ctx context.Context, gen int) {
	kind, uses := relayKindFor(s.resolveIngressMode())
	if !uses {
		return
	}
	base := s.relayOperator(kind)
	if base == "" {
		s.relayGaveUp(gen, "no_relay", "No relay is configured for this mode.")
		return
	}
	e, err := s.loadRelayEnrolment(kind, base)
	for attempt := 0; refusedForARecovery(err); attempt++ {
		// Refused while a recovery is put back, or may still be: asked again until
		// that is over, or this Identity Agent would have no relay until it starts
		// again.
		s.relayGaveUp(gen, "waiting", "This Identity Agent enrols at its relay once it can: "+err.Error())
		select {
		case <-ctx.Done():
			return
		case <-time.After(relayStartWait(attempt)):
		}
		// Both may be ready at once: a start that a later one, a lock or a stop has
		// ended meanwhile makes no enrolment.
		if ctx.Err() != nil {
			return
		}
		e, err = s.loadRelayEnrolment(kind, base)
	}
	if errors.Is(err, errRelayWaits) {
		// Not a failure: the relay is started again once what it waits for
		// is there (theRelayNoLongerWaits).
		s.relayGaveUp(gen, "waiting", "This Identity Agent enrols at its relay once it can: "+err.Error())
		return
	}
	if err != nil {
		s.relayGaveUp(gen, "no_enrolment", "This Identity Agent could not make its relay enrolment: "+err.Error())
		return
	}

	raid, name := e.record.AID, ""
	if kind.mode == relayproto.ModePublic {
		// A public address is the identity's own, so it serves the identity.
		if s.DataStore != nil {
			if id, err := s.DataStore.GetIdentity(); err == nil && id != nil && id.AID != "" {
				raid = id.AID
			}
		}
		name = s.publicRelayName()
	}
	sessionSigner, err := keri.NewSoftwareSigner(e.seed, true)
	if err != nil {
		s.relayGaveUp(gen, "no_enrolment", "The relay enrolment key could not be loaded: "+err.Error())
		return
	}
	kel := e.kel
	rm := relay.NewManager(relay.Config{
		BaseURL: base, Mode: kind.mode, EnrollmentAID: e.record.AID,
		KEL: func() []byte { return kel }, Session: sessionSigner,
		Requests: &relayEnrollmentSigner{seed: e.seed}, RAID: raid, Name: name,
		Handler: s.router, PrivateMayReach: s.privateAddressMayReach,
		TLS: s.relayTLS, HTTPClient: s.relayClient,
	})
	rm.Remember(e.record.Allocations)
	rm.OnChange(func(string, bool) { s.EndpointService.Refresh() })
	rm.OnAllocated(func(held []relay.Allocation) {
		// Through the record's lock: the owner's routes change the same record
		// (a domain waiting for its DNS proof, say).
		if err := s.updateRelayRecord(kind, func(rec *storedRelayEnrollment) {
			if rec.AID == e.record.AID {
				rec.Allocations = held
			}
		}); err != nil {
			log.Printf("[relay] WARNING: could not remember this Identity Agent's relay addresses, "+
				"so a restart may move them: %v", err)
		}
	})

	// Installed under the lock Stop reads it with, and only while this is still
	// the current generation: a newer one has stopped whatever it replaced and
	// must not find this installed behind it.
	s.mu.Lock()
	if !s.running || s.relayGen != gen || ctx.Err() != nil {
		s.mu.Unlock()
		rm.Stop()
		return
	}
	s.RelayManager = rm
	if s.EndpointService != nil {
		s.EndpointService.SetRelayManager(rm)
	}
	s.mu.Unlock()

	// Keep trying. A relay that cannot be reached at start-up (the network is
	// down, the machine just woke) is reached later without a restart.
	for attempt := 0; ; attempt++ {
		wait := relayStartWait(attempt)
		err := rm.Start(ctx)
		if err == nil || ctx.Err() != nil || errors.Is(err, relay.ErrStopped) {
			return
		}
		if st := rm.GetStatus(); st.State == relay.StateFailed {
			// Trying again cannot change it; it waits for the settings to.
			log.Printf("[relay] %s refused: %s", base, st.Reason)
			return
		}
		log.Printf("[relay] could not reach %s yet, trying again in %s: %v", base, wait, err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// relayedAddress is the address a request arrived at, when it came through a
// relay: the URL this Identity Agent holds for the allocation the stream's
// preamble names, taken from its own records. A private address is a path at
// the relay, so links this Identity Agent writes into a response must carry
// it; nothing a caller sends (a Host or X-Forwarded-Prefix header) decides it.
// reachedAtPrivateAddress reports whether r arrived through a relay at one of
// this Identity Agent's private addresses, by its own record of the address,
// never the relay's word. A relayed request whose address it cannot find in
// its records counts as private: that is the side that discloses less.
func (s *CoreServer) reachedAtPrivateAddress(r *http.Request) bool {
	p, ok := relayproto.PreambleFrom(r.Context())
	if !ok {
		return false
	}
	rm := s.currentRelay()
	if rm == nil {
		return true
	}
	a := rm.Lookup(p.Allocation)
	return a == nil || a.Mode != relayproto.ModePublic
}

func (s *CoreServer) relayedAddress(r *http.Request) (string, bool) {
	p, ok := relayproto.PreambleFrom(r.Context())
	if !ok {
		return "", false
	}
	rm := s.currentRelay()
	if rm == nil {
		return "", false
	}
	a := rm.Lookup(p.Allocation)
	if a == nil || a.URL == "" {
		return "", false
	}
	return strings.TrimRight(a.URL, "/"), true
}
