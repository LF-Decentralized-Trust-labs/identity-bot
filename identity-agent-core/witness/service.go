package witness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/boundedread"
	"identity-agent-core/store"
)

// ContactStore is the contacts read/write surface.
type ContactStore interface {
	GetContacts() ([]store.ContactRecord, error)
	GetContact(aid string) (*store.ContactRecord, error)
	SaveContact(contact store.ContactRecord) error
	ChangeContact(aid string, change func(*store.ContactRecord) error) error
	GetIdentity() (*store.IdentityState, error)
	SaveWitnessReceipt(rec store.WitnessReceiptRecord) error
	GetWitnessReceipts(eventSAID string) ([]store.WitnessReceiptRecord, error)
	SaveTask(task store.TaskRecord) error
	GetTasks() ([]store.TaskRecord, error)
}

// EventPoster broadcasts to remote witness HTTP endpoints.
type EventPoster func(ctx context.Context, witnessURL string, body []byte) (map[string]interface{}, error)

// Service is the IA-side witness engine.
type Service struct {
	verdicts    verifiedLogs
	receiptMu   sync.Mutex
	Store       Store
	Contacts    ContactStore
	Driver      drivers.KeriEngine
	HTTPClient  *http.Client
	PostEvent   EventPoster
	delegatesMu sync.Mutex
	// receiving is a fixed set of locks, one chosen by a hash of the
	// identity, so one identity's events are judged and stored one at a time:
	// an event judged against a log another event is changing could be stored
	// on a history that no longer exists. Fixed, so identifiers anybody can
	// send cannot grow it; two identities sharing a lock only wait in turn.
	receiving [receivingLocks]sync.Mutex
	// confirmed is, by identity and witness, the newest event a witness was
	// shown to hold, by its signed tip or its receipt: its place and digest.
	confirmed sync.Map
	// otherwise is, by identity and witness, a witness found holding another
	// event than the kept log's at one of its places (HeldOtherwise).
	otherwise sync.Map
	// AskToCoverDelegates says whether this agent's witness requests ask for
	// the identities it delegates to be witnessed too.
	AskToCoverDelegates func() bool
	// SignAsRequester signs a witness request as this Identity Agent's
	// identity, with its current key, where it holds it. Answers to requests
	// are signed with the witness key instead (SignReceipt).
	SignAsRequester func(statement string) (string, error)
	// acceptMu serialises acting on answers to witness requests, so one answer
	// is not acted on twice.
	acceptMu sync.Mutex
	// FetchTip asks a witness how far it holds an identity's key log. Replaceable
	// so a test needs no network.
	FetchTip func(ctx context.Context, url string) (TipAnswer, error)
	// FetchEvent asks a witness for one signed event of a key log.
	FetchEvent  func(ctx context.Context, url string) (SignedEvent, error)
	OurAID      func() string
	OurOOBI     func() string
	BackendType string
	OnEvent     func(eventType string, payload map[string]interface{})

	// SignReceipt signs a short statement as this witness, a tip statement or an
	// answer to a witness request, returning the witness's own identifier
	// alongside the signature. It does not receipt key events: SignEventReceipt
	// does, over the event's bytes.
	//
	// Supplied by the host rather than done here because the key belongs to the
	// agent, not to this package. Unset means this agent cannot witness, and
	// those answers are refused rather than issued as something that looks like
	// a statement and proves nothing.
	SignReceipt func(said string) (witnessAID, cesrSig string, err error)
	// SignEventReceipt signs a key event's serialised bytes as this witness, with
	// an indexed signature, for the event's witness list: the form keripy's
	// Hab.witness makes. It finds this witness's own place in the list, and
	// refuses when it is not in it. Unset means this agent cannot receipt events.
	SignEventReceipt func(rawEvent []byte, designated []string) (witnessAID, cesrSig string, err error)
	// OurWitnessAID reports the identifier this agent witnesses under, without
	// signing anything.
	//
	// Needed where the identifier is the answer rather than a by-product:
	// publishing it so a peer can designate this agent, and naming it when
	// standing down. Supplied by the host for the same reason SignReceipt is —
	// the key belongs to the agent, not to this package.
	OurWitnessAID func() (string, error)
	// OurEntityType reports whether this agent belongs to a person or an
	// organization. A peer may only witness for its own kind, so an agent that
	// cannot answer this enrols no peer witnesses at all.
	OurEntityType func() EntityType
	// CheckIdentity asks a witness service which identity it is answering as,
	// so a pinned identifier can be confirmed before it is designated. Nil uses
	// a plain HTTP request; set in tests so they need no network.
	CheckIdentity IdentityChecker
	// IsOfficialService reports whether a witness is a registered service
	// provider rather than a peer.
	//
	// Service providers are exempt from the same-kind rule: one serves a large
	// population, so naming it discloses almost nothing about its subject.
	// Asked of the provider registry rather than read off a per-contact flag,
	// so the exemption is a line in a shipped file that somebody can audit.
	IsOfficialService func(aidOrURL string) bool

	// KeyLogOf reads an identity's key log as this agent keeps it: the bytes
	// each event was published as, in order. An identity founded when the
	// registry listed more witnesses keeps reaching all of them, and is
	// finalized against its own threshold, because the witnesses and the
	// threshold are read from this log (drivers.WitnessingOf) whatever a NEW
	// identity would be given today.
	//
	// An error means the log cannot be read now, and then no receipt is
	// counted: a list this agent cannot read is not an empty one, and not a
	// list nobody checks either. Nil means this agent keeps no log to ask, and
	// is the same.
	KeyLogOf func(aid string) ([][]byte, error)

	// telMu serialises storing registry events, so two submissions that
	// together complete a credential's chain are checked one after the other.
	telMu      sync.Mutex
	mu         sync.Mutex
	finalizeWg map[string]chan struct{}

	// sending counts, by identity, the sends to witnesses that have begun and
	// not completed.
	sendingMu sync.Mutex
	sending   map[string]int

	// rearmed holds the events given another wait this run (see rearm).
	rearmed sync.Map

	// cut is, by identity and witness, what this run knows of telling a
	// witness of the rotation that cut it (TellWitnessesCut).
	cutMu sync.Mutex
	cut   map[string]cutWitness

	// bg tracks the work this service starts on its own, which writes to the
	// store after the call that started it has returned. See background.
	bgMu      sync.Mutex
	bgStopped bool
	bgDone    chan struct{}
	bg        sync.WaitGroup
}

// stopping is closed once Stop has been called.
func (s *Service) stopping() <-chan struct{} {
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	if s.bgDone == nil {
		s.bgDone = make(chan struct{})
	}
	return s.bgDone
}

// background runs fn on its own goroutine, counted so that Wait covers it. Once
// Stop has been called nothing more is started and it reports false: work that
// begins after the store is closing would be lost, and the caller is told so.
func (s *Service) background(fn func()) bool {
	s.bgMu.Lock()
	if s.bgStopped {
		s.bgMu.Unlock()
		return false
	}
	s.bg.Add(1)
	s.bgMu.Unlock()
	go func() {
		defer s.bg.Done()
		fn()
	}()
	return true
}

// Stop refuses any further background work and wakes what is only waiting. It
// does not wait: Wait does, so the caller can bound it.
func (s *Service) Stop() {
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	if s.bgStopped {
		return
	}
	s.bgStopped = true
	if s.bgDone == nil {
		s.bgDone = make(chan struct{})
	}
	close(s.bgDone)
}

// Wait returns once the background work started before Stop has finished.
func (s *Service) Wait() { s.bg.Wait() }

// sendBegun marks a send of aid's events to a witness as in flight, and
// returns what marks it complete.
func (s *Service) sendBegun(aid string) func() {
	s.sendingMu.Lock()
	if s.sending == nil {
		s.sending = map[string]int{}
	}
	s.sending[aid]++
	s.sendingMu.Unlock()
	return func() {
		s.sendingMu.Lock()
		if s.sending[aid]--; s.sending[aid] <= 0 {
			delete(s.sending, aid)
		}
		s.sendingMu.Unlock()
	}
}

func (s *Service) sendsInFlight(aid string) bool {
	s.sendingMu.Lock()
	defer s.sendingMu.Unlock()
	return s.sending[aid] > 0
}

func NewService(st Store, contacts ContactStore, driver drivers.KeriEngine, backendType string) *Service {
	if backendType == "" {
		backendType = BackendDesktop
	}
	_ = InitDefaultConfig(st, backendType)
	s := &Service{
		Store:       st,
		Contacts:    contacts,
		Driver:      driver,
		BackendType: backendType,
		HTTPClient:  &http.Client{Timeout: 10 * time.Second},
		finalizeWg:  make(map[string]chan struct{}),
	}
	s.PostEvent = s.defaultPostEvent
	s.FetchTip = s.defaultFetchTip
	s.FetchEvent = s.defaultFetchEvent
	return s
}

func (s *Service) defaultFetchEvent(ctx context.Context, url string) (SignedEvent, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return SignedEvent{}, err
	}
	s.proveRead(req)
	resp, err := s.guardedGet(req)
	if err != nil {
		return SignedEvent{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return SignedEvent{}, fmt.Errorf("witness GET %d", resp.StatusCode)
	}
	var out SignedEvent
	raw, err := boundedread.All(resp.Body, boundedread.Document)
	if err != nil {
		return SignedEvent{}, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return SignedEvent{}, err
	}
	return out, nil
}

// EventAt is one event of an identity's key log as a witness holds it, with
// its controller's signature: what an Identity Agent asks for to take up an
// event signed on the device that holds the key.
func (s *Service) EventAt(aid string, sn int) (SignedEvent, error) {
	kel, err := s.Store.GetKelEvents(aid)
	if err != nil {
		return SignedEvent{}, err
	}
	for _, e := range kel {
		if sigs := e.ControllerSignatures(); e.SequenceNum == sn && e.RawBytesB64 != "" && len(sigs) > 0 {
			return SignedEvent{RawBytesB64: e.RawBytesB64, CesrSignature: sigs[0], Signatures: sigs}, nil
		}
	}
	return SignedEvent{}, ErrNotHeld
}

// EventsHeldAt asks each designated witness for the event at sn of an
// identity's key log. What comes back is only a candidate: the asker checks
// it extends its own key log and is signed by the identity's key.
func (s *Service) EventsHeldAt(ctx context.Context, aid string, sn int, designated []string) []SignedEvent {
	ctx = s.presentingInception(ctx, aid)
	targets := s.designatedTargets(designated)
	var out []SignedEvent
	for _, key := range designated {
		w, ok := targets[key]
		if !ok {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		url := witnessBase(w.URL) + witnessPathPrefix(w.Commercial) + "/witness/kel/" + aid + "/event/" + strconv.Itoa(sn)
		ev, err := s.FetchEvent(cctx, url)
		cancel()
		if err == nil && ev.RawBytesB64 != "" {
			out = append(out, ev)
		}
	}
	return out
}

func (s *Service) defaultFetchTip(ctx context.Context, url string) (TipAnswer, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return TipAnswer{}, err
	}
	s.proveRead(req)
	resp, err := s.guardedGet(req)
	if err != nil {
		return TipAnswer{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return TipAnswer{}, fmt.Errorf("witness GET %d", resp.StatusCode)
	}
	var out TipAnswer
	raw, err := boundedread.All(resp.Body, 1<<16)
	if err != nil {
		return TipAnswer{}, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return TipAnswer{}, err
	}
	return out, nil
}

// SignedEvent is a key event as published, with its controller's signature.
type SignedEvent struct {
	RawBytesB64   string `json:"raw_bytes_b64"`
	CesrSignature string `json:"cesr_signature"`
	// Signatures are every controller signature over the event, for an
	// identity with several signers; CesrSignature is the first.
	Signatures []string `json:"cesr_signatures,omitempty"`
}

// TipAnswer is a witness's answer to how far it holds an identity's key log:
// the newest event's place and digest (-1 and empty when it holds nothing),
// signed by the witness's key together with the nonce it was asked with.
type TipAnswer struct {
	AID        string `json:"aid"`
	Nonce      string `json:"nonce"`
	SN         int    `json:"sn"`
	SAID       string `json:"said"`
	WitnessAID string `json:"witness_aid"`
	Signature  string `json:"signature"`
}

// TipStatement is what a witness signs in a TipAnswer.
func TipStatement(aid, nonce string, sn int, said string) string {
	return fmt.Sprintf("witness-kel-tip/v1\n%s\n%s\n%d\n%s", aid, nonce, sn, said)
}

// KelTip is this witness's signed answer for how far it holds aid's key log.
// When the asker may not read it (see MayRead) the answer is the one for a log
// that is not held, signed all the same, so the two cannot be told apart. A log
// that cannot be read is an error, and nothing is signed.
func (s *Service) KelTip(aid, nonce string, mayRead bool) (TipAnswer, error) {
	if s.SignReceipt == nil {
		return TipAnswer{}, fmt.Errorf("this agent has no witnessing key")
	}
	out := TipAnswer{AID: aid, Nonce: nonce, SN: -1}
	if mayRead {
		// A log that cannot be read is not answered at all: signing a tip of
		// -1 for it would say nothing is held.
		kel, err := s.Store.GetKelEvents(aid)
		if err != nil {
			return TipAnswer{}, fmt.Errorf("%w: %v", ErrStoreUnreadable, err)
		}
		if len(kel) > 0 {
			last := kel[len(kel)-1]
			out.SN, out.SAID = last.SequenceNum, last.EventSAID
		}
	}
	wit, sig, err := s.SignReceipt(TipStatement(aid, nonce, out.SN, out.SAID))
	if err != nil {
		return TipAnswer{}, err
	}
	out.WitnessAID, out.Signature = wit, sig
	return out, nil
}

// askTip asks one witness for its tip with a fresh nonce, and believes the
// answer only when it carries that nonce and is signed by that witness's key.
func (s *Service) askTip(ctx context.Context, w witnessTarget, key, aid string) (HeldTip, bool) {
	ctx = s.presentingInception(ctx, aid)
	nonce, err := aFreshNonce()
	if err != nil {
		return HeldTip{}, false
	}
	url := witnessBase(w.URL) + witnessPathPrefix(w.Commercial) + "/witness/kel/" + aid + "/tip?nonce=" + nonce
	answer, err := s.FetchTip(ctx, url)
	if err != nil {
		return HeldTip{}, false
	}
	return heldTipOf(aid, key, nonce, answer)
}

// aFreshNonce is a nonce made for one question to a witness.
func aFreshNonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// presentedInception is the context key under which a read of a key log
// carries the inception it presents (HeaderInception), and whose log that is.
type presentedInception struct{}

// presented is the inception a read presents, and the identity whose log it
// founds.
type presented struct {
	aid, proof string
}

// presentingInception is ctx carrying the inception of aid's key log, as
// this Identity Agent keeps it, for the reads made under it to present.
//
// A read signed by this Identity Agent's own identity (SignRead) is answered
// for that identity's log alone. A pairwise identity this Identity Agent
// holds, such as an owner identity, has a log of its own, and a witness
// answers a read of it as for a log not held unless the reader presents its
// inception (MayRead). Its controller can always present it, so a read of a
// log kept here does, and is answered with what the witness really holds.
// Nothing is presented for a log not kept here.
func (s *Service) presentingInception(ctx context.Context, aid string) context.Context {
	if s.KeyLogOf == nil {
		return ctx
	}
	events, err := s.KeyLogOf(aid)
	if err != nil || len(events) == 0 {
		return ctx
	}
	proof, ok := inceptionHeader(events[0])
	if !ok {
		return ctx
	}
	return context.WithValue(ctx, presentedInception{}, presented{aid: aid, proof: proof})
}

// proveRead adds to req what lets a witness answer it. A read of a log whose
// inception it presents, other than this Identity Agent's own identity's,
// carries that inception alone: signing it as the reader as well would tell
// the witness of a pairwise identity which identity controls it, and a
// pairwise identity is never linked to the root by its own reads. Any other
// read is signed as the reader (SignRead), and presents an inception where it
// has one.
func (s *Service) proveRead(req *http.Request) {
	p, ok := req.Context().Value(presentedInception{}).(presented)
	// Only for the log the request reads: an inception paired with another
	// identity's read proves nothing, and would show that log to the witness.
	ok = ok && logRead(req) == p.aid
	if ok {
		req.Header.Set(HeaderInception, p.proof)
		if p.aid != s.ourAID() {
			return
		}
	}
	s.SignRead(req)
}

// logRead is the identifier whose key log req reads (/witness/kel/{aid}/...),
// or "" for a request that reads none.
func logRead(req *http.Request) string {
	_, rest, found := strings.Cut(req.URL.Path, "/witness/kel/")
	if !found {
		return ""
	}
	aid, _, _ := strings.Cut(rest, "/")
	return aid
}

// AskedTip is a witness's signed answer with the nonce it was asked with.
type AskedTip struct {
	Nonce  string
	Answer TipAnswer
}

// AskTips asks each designated witness this agent can reach for its signed tip
// of aid's key log, each with a nonce of its own that is made here, from the
// system's random source, for this one question and never kept or reused. It
// returns what came back and checks nothing: whoever decides on the answers
// (anchored.AgreedTip) checks the nonce, the witness's key and the signature.
// A witness it cannot reach, or does not know, is left out.
func (s *Service) AskTips(ctx context.Context, aid string, designated []string) []AskedTip {
	known := s.designatedTargets(designated)
	var out []AskedTip
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, key := range designated {
		w, ok := known[key]
		if !ok {
			continue
		}
		wg.Add(1)
		go func(w witnessTarget) {
			defer wg.Done()
			b := make([]byte, 16)
			if _, err := rand.Read(b); err != nil {
				return
			}
			nonce := base64.RawURLEncoding.EncodeToString(b)
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			url := witnessBase(w.URL) + witnessPathPrefix(w.Commercial) + "/witness/kel/" + aid + "/tip?nonce=" + nonce
			answer, err := s.FetchTip(cctx, url)
			if err != nil {
				return
			}
			mu.Lock()
			out = append(out, AskedTip{Nonce: nonce, Answer: answer})
			mu.Unlock()
		}(w)
	}
	wg.Wait()
	return out
}

// heldTipOf checks a witness's answer: for this identity, with this nonce,
// signed by the witness asked.
func heldTipOf(aid, witnessKey, nonce string, a TipAnswer) (HeldTip, bool) {
	if a.AID != aid || a.Nonce != nonce || a.WitnessAID != witnessKey || (a.SN >= 0) == (a.SAID == "") {
		return HeldTip{}, false
	}
	if drivers.VerifyReceipt(witnessKey, TipStatement(aid, nonce, a.SN, a.SAID), a.Signature) != nil {
		return HeldTip{}, false
	}
	return HeldTip{SN: a.SN, SAID: a.SAID}, true
}

// KelHeldBy asks each designated witness how far the key log it holds for aid
// goes, and returns, by witness key, the sequence number and digest of the
// newest event each holds. A witness that cannot be reached, holds nothing, or
// does not sign, with its own key, the tip together with the nonce it was
// asked with, is left out: so an answer is fresh and the witness's own.
func (s *Service) KelHeldBy(ctx context.Context, aid string, designated []string) map[string]HeldTip {
	held, _ := s.KelHeldByEach(ctx, aid, designated)
	for key, tip := range held {
		if tip.SN < 0 {
			delete(held, key)
		}
	}
	return held
}

// KelHeldByEach is KelHeldBy that also says which designated witnesses did not
// give a signed answer (unreachable, unknown here, or not theirs), and keeps a
// witness that answered it holds nothing, with a tip of -1. A witness that did
// not answer is not one that holds nothing: a caller that needs to know the
// log is not at a witness cannot take silence for it.
func (s *Service) KelHeldByEach(ctx context.Context, aid string, designated []string) (held map[string]HeldTip, silent []string) {
	known := s.designatedTargets(designated)
	held = map[string]HeldTip{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, key := range designated {
		w, ok := known[key]
		if !ok {
			silent = append(silent, key)
			continue
		}
		wg.Add(1)
		go func(key string, w witnessTarget) {
			defer wg.Done()
			tip, ok := s.askTip(ctx, w, key, aid)
			mu.Lock()
			defer mu.Unlock()
			if !ok {
				silent = append(silent, key)
				return
			}
			held[key] = tip
		}(key, w)
	}
	wg.Wait()
	sort.Strings(silent)
	return held, silent
}

// HeldTip is the newest event a witness holds for an identity.
type HeldTip struct {
	SN   int
	SAID string
}

// designatedTargets finds, by witness key, where each witness is reached:
// among this agent's witnesses and the service witnesses it can find.
func (s *Service) designatedTargets(designated []string) map[string]witnessTarget {
	known := map[string]witnessTarget{}
	// A bootstrap witness's address is pinned: a contact naming the same key
	// does not redirect where it is asked.
	for _, b := range FindableWitnesses() {
		known[b.WitnessKey] = witnessTarget{AID: b.AID, WitnessKey: b.WitnessKey, URL: b.URL, Commercial: true}
	}
	if contacts, err := s.Contacts.GetContacts(); err == nil {
		for _, c := range contacts {
			// Only a contact the owner added or accepted can be named by a
			// witness key: a stranger's introduction records whatever key it
			// claims, and mapping it here would send key events to it.
			if !ownerVouchesFor(c) {
				continue
			}
			if meta, _ := s.Store.GetContactMeta(c.AID); meta != nil && meta.WitnessKey != "" {
				if _, pinned := known[meta.WitnessKey]; !pinned {
					known[meta.WitnessKey] = witnessTarget{AID: c.AID, URL: c.OobiURL, WitnessKey: meta.WitnessKey}
				}
			}
		}
	}
	return known
}

// KnownAddresses is where each witness may be reached, for a read that looks a
// witness up by its key (ReadWitnessCopies): the service witnesses it can find,
// whose addresses are pinned, and every contact the owner vouches for that says it
// is a witness. A contact's word for its key is not checked when it is kept,
// and a witness's key is public, so two contacts may name one key: both
// addresses are given, and the read believes only what that key signed.
func (s *Service) KnownAddresses() []BootstrapWitness {
	pool := FindableWitnesses()
	pinned := map[string]bool{}
	for _, b := range pool {
		pinned[b.WitnessKey] = true
	}
	contacts, err := s.Contacts.GetContacts()
	if err != nil {
		return pool
	}
	for _, c := range contacts {
		if !ownerVouchesFor(c) {
			continue
		}
		if meta, _ := s.Store.GetContactMeta(c.AID); meta != nil && meta.WitnessKey != "" && !pinned[meta.WitnessKey] {
			pool = append(pool, BootstrapWitness{AID: c.AID, WitnessKey: meta.WitnessKey, URL: witnessBase(c.OobiURL)})
		}
	}
	return pool
}

func (s *Service) defaultPostEvent(ctx context.Context, witnessURL string, body []byte) (map[string]interface{}, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, witnessURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	// A POST carries a body that must go where it was addressed and nowhere
	// else, so no redirect is followed; an answer to a request is also held to
	// the address it dials (see guardedClient).
	// Every POST is held to the address it dials, with no proxy. A local
	// address is allowed only where the caller said so (see
	// ownersLocalAllowed); a name that resolves inward is refused at the dial.
	local, _ := ctx.Value(guardKey{}).(bool)
	resp, err := guardedClient(s.HTTPClient.Timeout, local).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := boundedread.All(resp.Body, boundedread.Document)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, &witnessRefusal{status: resp.StatusCode, body: string(raw)}
	}
	var out map[string]interface{}
	_ = json.Unmarshal(raw, &out)
	return out, nil
}

// Threshold is the configured receipt count, as thresholdFor reads it: the value
// stored, not lifted to a floor. It describes the configuration and is not what
// any one event is finalized against, which is the toad the event's own key log
// carries (see thresholdFor). The shipped value (DefaultThreshold, the cap's
// majority) is stored as 5 on every install, so a 5 cannot be told from "never
// set" and is read as unset by configuredRaise; any other value is a raise.
func (s *Service) Threshold() int {
	v, _ := s.Store.GetConfig("threshold")
	n, _ := strconvAtoi(v, DefaultThreshold)
	return n
}

// ownThreshold is the receipt count the identity's own key log asks for, or
// false when it cannot be read.
func (s *Service) ownThreshold() (int, bool) {
	if s.OurAID == nil {
		return 0, false
	}
	aid := s.OurAID()
	if aid == "" {
		return 0, false
	}
	row, err := s.witnessing(aid, "", nil)
	if err != nil {
		return 0, false
	}
	return s.thresholdFor(row), true
}

// configuredRaise is a threshold the owner set explicitly above the shipped
// default, or 0 when none was set. The default itself is a majority of the cap,
// which no smaller witness set can reach, so it is never a raise. Below the
// default it is honoured (a lower value does lower what is asked), exactly as
// Threshold reports it.
func (s *Service) configuredRaise() int {
	n := s.Threshold()
	if n == DefaultThreshold {
		return 0
	}
	return n
}

// thresholdFor is how many receipts an event is finalized against: the toad its
// own key log recorded, over the witnesses that log designates. A configured
// threshold can only raise it, and only up to the number of witnesses
// designated, since a higher one could never be met.
func (s *Service) thresholdFor(row drivers.EventWitnessing) int {
	at := row.Threshold
	if raise := s.configuredRaise(); raise > at {
		at = raise
		if n := len(row.Designated); at > n {
			at = n
		}
		if at < row.Threshold {
			at = row.Threshold
		}
	}
	return at
}

func (s *Service) MaxWitnesses() int {
	v, _ := s.Store.GetConfig("max_witnesses")
	n, _ := strconvAtoi(v, MaxWitnessSetSize)
	return n
}

func (s *Service) OOBIExtensions() map[string]interface{} {
	outgoing, _ := s.Store.CountWitnessingFor()
	capOK := outgoing < MaxOutgoingWitnessing
	// The key this agent signs receipts with, so anybody who wants it to
	// witness for them can name it in their inception event. Without publishing
	// this an agent can be asked to witness and can never be DESIGNATED, since
	// what an event names is the witness key and not the contact.
	//
	// Public by design: it is a verifying key, and it appears in the events of
	// everybody this agent witnesses for.
	witnessKey, err := s.witnessAID()
	if err != nil {
		witnessKey = ""
	}
	return map[string]interface{}{
		"witness_key":                witnessKey,
		"backend_type":               s.BackendType,
		"witness_capacity_available": capOK,
		"witness_outgoing_count":     outgoing,
		"witness_outgoing_max":       MaxOutgoingWitnessing,
	}
}

// ReceiveEvent implements C2 — witness-side receipt of a key event.
//
// Takes the event as published, plus the controller's signature over those
// bytes. Both are required, and that is the point of this function rather than
// an inconvenience in it.
//
// A receipt says: this witness saw this exact event, and the identity it claims
// to come from authorised it. Neither half can be established from a parsed
// event. The digest is over an exact byte sequence in an exact field order, so
// a re-encoded event is a different event; and there is nothing to check
// authorship against without a signature. Receipting on those terms produces
// evidence that somebody sent a JSON object, which is not what a receipt is
// read as meaning.
func (s *Service) ReceiveEvent(signerAID string, rawEvent []byte, cesrSig string) (map[string]interface{}, error) {
	var sigs []string
	if cesrSig != "" {
		sigs = []string{cesrSig}
	}
	return s.ReceiveSignedEvent(signerAID, rawEvent, sigs)
}

// ReceiveSignedEvent is ReceiveEvent for an event carrying any number of
// controller signatures: one for each signer of an identity with several. It is
// judged against the key log held here by keri-go's Admit, so it is receipted
// when it extends the log, repeats an event the log holds, or is a recovery
// rotation replacing the interactions after the last establishment event (those
// are kept as superseded, never deleted). A correctly signed event at a place
// the log holds a different event at, which may not replace it, is refused and
// kept as evidence of duplicity.
func (s *Service) ReceiveSignedEvent(signerAID string, rawEvent []byte, sigs []string) (map[string]interface{}, error) {
	if len(rawEvent) == 0 {
		return nil, fmt.Errorf("missing_event_bytes")
	}
	var event map[string]interface{}
	if err := json.Unmarshal(rawEvent, &event); err != nil {
		return nil, fmt.Errorf("invalid event")
	}
	if signerAID == "" {
		signerAID = eventAID(event)
	}
	if signerAID == "" {
		return nil, fmt.Errorf("missing signer aid")
	}
	mu := s.receivingLock(signerAID)
	mu.Lock()
	defer mu.Unlock()
	if len(sigs) == 0 {
		// Refused rather than receipted unsigned. A witness that will attest to
		// an unsigned event is a witness anyone can make say anything, and its
		// receipts stop distinguishing a real history from an invented one.
		return nil, fmt.Errorf("unsigned_event")
	}
	meta, _ := s.Store.GetContactMeta(signerAID)
	enrolAs, enrolUnder := "", ""
	if meta != nil && meta.WitnessingFor {
		// A delegate is witnessed only while its delegator is.
		if delegator := s.delegateOf(signerAID); delegator != "" {
			if dm, _ := s.Store.GetContactMeta(delegator); dm == nil || !dm.WitnessingFor {
				s.dropDelegatesOf(delegator)
				return nil, ErrNotWitnessing
			}
		}
	} else {
		// An identity delegated by one this agent witnesses for is witnessed
		// too, from its inception, when the delegator's key log this agent
		// holds approves exactly that inception: the delegator has already
		// said it is theirs, in the log this agent agreed to witness. The
		// operator can switch this off or cap it.
		delegator, ok := s.delegatorApproves(event)
		if !ok {
			return nil, ErrNotWitnessing
		}
		if !s.delegatesAccepted(delegator) {
			return nil, fmt.Errorf("not_witnessing: the delegator's agreement does not cover its delegates, or this witness's operator does not accept them")
		}
		enrolAs, enrolUnder = BackendDesktop, delegator
		if dm, _ := s.Store.GetContactMeta(delegator); dm != nil && dm.BackendType != "" {
			enrolAs = dm.BackendType
		}
	}
	seq, err := eventSeq(event)
	if err != nil {
		return nil, fmt.Errorf("invalid_sequence")
	}
	if last, _ := s.Store.LastKelSeq(signerAID); seq > last+1 {
		return nil, errSequenceGap
	}
	got, err := s.admit(signerAID, rawEvent, sigs)
	switch {
	case errors.Is(err, errUnverifiableLog):
		if last, _ := s.Store.LastKelSeq(signerAID); last >= 0 && seq <= last {
			return s.alreadyHeld(signerAID, seq, eventSAID(event))
		}
		return nil, fmt.Errorf("rejected: %w", err)
	case errors.Is(err, errPlaceTaken):
		// An interaction a recovery rotation replaced, sent again, is kept
		// as superseded already: it is not evidence of duplicity.
		if got != nil && got.conflict != nil && !s.supersededHere(signerAID, got.conflict.EventSAID) {
			got.conflict.SeenAt = NowRFC3339()
			if serr := s.Store.SaveKelConflict(*got.conflict); serr != nil {
				log.Printf("[witness] could not keep a conflicting event of %s: %v", signerAID, serr)
			}
		}
		return nil, errPlaceTaken
	case errors.Is(err, errSequenceGap):
		return nil, errSequenceGap
	case err != nil && err.Error() == "unsigned_event":
		return nil, err
	case err != nil:
		return nil, fmt.Errorf("rejected: %w", err)
	}
	if got.Repeat {
		// A repeat may carry signatures this witness did not hold, which
		// are kept; it is answered with the receipt already issued.
		if got.held != nil {
			merged := mergeSignatures(got.held.ControllerSignatures(), got.Signatures)
			if len(merged) > len(got.held.ControllerSignatures()) {
				if err := s.Store.SetKelSignatures(signerAID, seq, merged); err != nil {
					return nil, err
				}
			}
		}
		if held, err := s.alreadyHeld(signerAID, seq, eventSAID(event)); err == nil {
			return held, nil
		}
		// Held, but never receipted here: receipted now.
	}
	if enrolAs != "" {
		if err := s.enrollWitnessingFor(signerAID, enrolAs); err != nil {
			return nil, err
		}
		// Held under its delegator, with no contact made for it: who is a
		// contact is the owner's to say.
		s.recordDelegate(signerAID, enrolUnder)
	}

	now := NowRFC3339()
	said := eventSAID(event)
	if said == "" {
		return nil, fmt.Errorf("rejected: the event states no digest, so it has no identifier to be receipted under")
	}
	// The published bytes are stored alongside the readable form. Storing only
	// the readable form is what made every event a witness held unverifiable
	// after the fact. Only the signatures that verified are kept.
	stored := KelEvent{
		SignerAID: signerAID, SequenceNum: seq, EventJSON: string(rawEvent),
		EventSAID: said, StoredAt: now,
		RawBytesB64: base64.StdEncoding.EncodeToString(rawEvent),
		Signatures:  got.Signatures,
	}
	switch {
	case got.Repeat:
	case got.Supersedes > 0:
		if err := s.Store.SupersedeKelEvents(signerAID, stored,
			int(got.Log.State().SN())+got.Supersedes-1); err != nil {
			return nil, err
		}
	default:
		if err := s.Store.StoreKelEvent(stored); err != nil {
			return nil, err
		}
	}

	// Signed with a key, or not issued at all.
	//
	// What stood here derived the "signature" by hashing the receipt itself:
	// public data in, public data out, no key involved. Anybody holding the
	// event could produce the same value, so it distinguished a genuine witness
	// from an impostor not at all, while looking exactly like protection to
	// every reader downstream.
	//
	// Refusing is the right failure. A witness that cannot sign has nothing to
	// say, and saying it anyway is what made this dangerous rather than merely
	// incomplete — the controller believed its event was witnessed and it was
	// not.
	if s.SignEventReceipt == nil {
		return nil, fmt.Errorf("this agent has no witnessing key, so it cannot receipt anything")
	}
	var designated []string
	if got.State != nil {
		designated = got.State.Witnesses()
	}
	witnessAID, sig, serr := s.SignEventReceipt(rawEvent, designated)
	if errors.Is(serr, ErrNotDesignated) {
		// An event from before this witness was named (an identifier made without
		// witnesses and given them by a rotation) is held, because the log it
		// witnesses from there on carries on from it, and is not receipted: this
		// witness is not in its list, and a receipt from outside the list counts
		// for nothing. Said so, rather than failed, so the controller seeding the
		// log can tell it from a refusal.
		return map[string]interface{}{"event_said": said, "sequence_number": seq, "held": true, "receipted": false}, nil
	}
	if serr != nil {
		return nil, fmt.Errorf("could not sign a receipt: %w", serr)
	}
	// The five fields keripy's receipt has, naming the controller and not this
	// witness; who signed is the attached signature.
	rct, rerr := drivers.ReceiptMessage(signerAID, uint64(seq), said)
	if rerr != nil {
		return nil, rerr
	}
	var receipt map[string]interface{}
	_ = json.Unmarshal(rct, &receipt)
	receiptJSON := rct

	_ = s.Store.SaveIssuedReceipt(IssuedReceipt{
		SignerAID: signerAID, EventSAID: said, SequenceNum: seq,
		WitnessAID: witnessAID, ReceiptJSON: string(receiptJSON),
		CesrSignature: sig, IssuedAt: now,
	})

	meta, _ = s.Store.GetContactMeta(signerAID)
	if meta == nil {
		meta = &ContactMeta{ContactAID: signerAID, BackendType: BackendDesktop, WitnessStatus: StatusOnline, WitnessingFor: true}
	}
	meta.LastReceiptAt = now
	_ = s.Store.SaveContactMeta(*meta)

	return map[string]interface{}{
		"event_said": said, "witness_aid": witnessAID, "sequence_number": seq,
		"receipt": receipt, "cesr_signature": sig,
	}, nil
}

// receivingLocks is how many locks events are judged under.
const receivingLocks = 64

// receivingLock is the lock aid's events are judged and stored under.
func (s *Service) receivingLock(aid string) *sync.Mutex {
	h := fnv.New32a()
	h.Write([]byte(aid))
	return &s.receiving[h.Sum32()%receivingLocks]
}

// eventBody is an event as it is sent to a witness: its published bytes and
// every controller signature over them. cesr_signatures is the whole list and
// cesr_signature its first, for a witness that reads one.
func eventBody(signerAID, rawB64 string, sigs []string) []byte {
	sigs = nonEmpty(sigs)
	m := map[string]interface{}{"aid": signerAID, "event_b64": rawB64, "cesr_signature": ""}
	if len(sigs) > 0 {
		m["cesr_signature"] = sigs[0]
		m["cesr_signatures"] = sigs
	}
	body, _ := json.Marshal(m)
	return body
}

func nonEmpty(sigs []string) []string {
	var out []string
	for _, s := range sigs {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// CurrentVerifiedKey is the key aid signs with now, from the key log this
// witness holds for it, checked end to end: every event is signed by the key
// the log itself puts in force at that point, so a rotation is followed and a
// log with an unsigned or unreadable event names no key at all. An identity
// this witness holds no log for has none either; it is not witnessing it.
//
// ONE KEY. The key is the identity's signing key (drivers.TheSigningKey): the
// one key whose signature alone meets the log's signing threshold. A log whose
// current keys must sign together has none, and its record is refused.
//
// The verdict is kept per log, keyed by a digest of every event and signature
// held, so a route open to anybody does not check the whole log again for each
// request; a log that gains an event, or changes in any byte, is a different
// log and is checked again.
func (s *Service) CurrentVerifiedKey(aid string) (ed25519.PublicKey, error) {
	held, err := s.Store.GetKelEvents(aid)
	if err != nil || len(held) == 0 {
		return nil, ErrNotWitnessing
	}
	raws := make([][]byte, 0, len(held))
	sigs := make([][]string, 0, len(held))
	digest := sha256.New()
	for _, e := range held {
		raw, derr := base64.StdEncoding.DecodeString(e.RawBytesB64)
		each := e.ControllerSignatures()
		if e.RawBytesB64 == "" || derr != nil || len(each) == 0 {
			return nil, fmt.Errorf("the key log held for %s cannot be verified", aid)
		}
		raws = append(raws, raw)
		sigs = append(sigs, each)
		fmt.Fprintf(digest, "%d:%d:", len(raw), len(each))
		digest.Write(raw)
		for _, sig := range each {
			fmt.Fprintf(digest, "%d:", len(sig))
			digest.Write([]byte(sig))
		}
	}
	tip := fmt.Sprintf("%s|%x", aid, digest.Sum(nil))
	if key, ok := s.verdicts.get(tip); ok {
		return key, nil
	}
	res, err := drivers.ValidateKELFromBytes(drivers.ValidateKELInput{AID: aid, RawEvents: raws, Signatures: sigs})
	if err != nil {
		return nil, err
	}
	if !res.KelVerified {
		return nil, fmt.Errorf("the key log held for %s does not verify", aid)
	}
	// A record this witness keeps is checked against one key, so the identity
	// must have one key that signs for it alone (drivers.TheSigningKey): an
	// organisation's machine beside an owner key of no weight does; a key
	// state of several keys that must sign together does not, and its record
	// is refused rather than taken from one of them.
	signingKey, err := res.SigningKey()
	if err != nil {
		return nil, fmt.Errorf("the key log held for %s names no one key that signs for it: %w", aid, err)
	}
	raw, _, err := iacrypto.DecodeEd25519Key(signingKey, false)
	if err != nil {
		return nil, fmt.Errorf("the key log held for %s names no Ed25519 key: %w", aid, err)
	}
	key := ed25519.PublicKey(raw)
	s.verdicts.put(tip, key)
	return key, nil
}

// verifiedLogs remembers the key a log was verified to name, by the digest of
// the log. Only a verified log is kept; a log that does not verify is checked
// again, which costs what it cost before. Bounded, so identifiers sent to an
// open route cannot grow it.
type verifiedLogs struct {
	mu sync.Mutex
	m  map[string]ed25519.PublicKey
}

const maxVerifiedLogs = 1024

func (v *verifiedLogs) get(tip string) (ed25519.PublicKey, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	k, ok := v.m[tip]
	return k, ok
}

func (v *verifiedLogs) put(tip string, key ed25519.PublicKey) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.m == nil || len(v.m) >= maxVerifiedLogs {
		v.m = map[string]ed25519.PublicKey{}
	}
	v.m[tip] = key
}

// ErrNotDesignated is what SignEventReceipt returns for an event whose witness
// list does not include this witness.
var ErrNotDesignated = errors.New("this witness is not in the witness list of the event, so it cannot receipt it")

// ErrNotHeld is the answer of GetKelReplica and EventAt for what this witness
// holds nothing of. Any other error is a store that could not be read.
var ErrNotHeld = errors.New("not_found")

// ErrStoreUnreadable is a read that could not be answered because this
// witness's store could not be read. What is held is then unknown, and nothing
// is signed about it.
var ErrStoreUnreadable = errors.New("the witness store could not be read")

// GetKelReplica implements C4.
//
// Each event is answered as held: its fields, the exact bytes the controller
// published (raw_bytes_b64, which its identifier is a digest over and so the
// only part a reader can verify), the controller's signatures, and this
// witness's own receipt of it, when it issued one. A reader that wants a
// threshold of receipts asks each witness the identifier names and counts what
// each signed: nothing here vouches for another witness.
func (s *Service) GetKelReplica(signerAID string) ([]map[string]interface{}, error) {
	kel, err := s.Store.GetKelEvents(signerAID)
	if err != nil {
		return nil, err
	}
	if len(kel) == 0 {
		return nil, ErrNotHeld
	}
	out := make([]map[string]interface{}, 0, len(kel))
	for _, e := range kel {
		var m map[string]interface{}
		if json.Unmarshal([]byte(e.EventJSON), &m) != nil {
			continue
		}
		if e.RawBytesB64 != "" {
			m["raw_bytes_b64"] = e.RawBytesB64
		}
		if sigs := e.ControllerSignatures(); len(sigs) > 0 {
			m["cesr_signature"] = sigs[0]
			m["cesr_signatures"] = sigs
		}
		if rct, _ := s.Store.GetIssuedReceipt(signerAID, e.EventSAID); rct != nil && rct.CesrSignature != "" {
			m["witness_receipts"] = []map[string]interface{}{{
				"witness": rct.WitnessAID, "cesr_signature": rct.CesrSignature,
			}}
		}
		out = append(out, m)
	}
	return out, nil
}

// BroadcastEvent implements C1 — POST to all enrolled witnesses.
//
// Sends the event as published, with the controller's signature over those
// bytes. A witness cannot earn its receipt without both, so sending anything
// less would be asking for an attestation nobody could make honestly.
func (s *Service) BroadcastEvent(ctx context.Context, signerAID string, rawEvent []byte, cesrSigs ...string) error {
	if len(rawEvent) == 0 {
		return fmt.Errorf("an event cannot be broadcast without the bytes it was published as")
	}
	var event map[string]interface{}
	if err := json.Unmarshal(rawEvent, &event); err != nil {
		return fmt.Errorf("the event to broadcast is not readable: %w", err)
	}
	if len(nonEmpty(cesrSigs)) == 0 {
		// Reported rather than sent. Every witness would refuse it, so sending
		// it would turn one local fault into a round of remote refusals whose
		// cause is much harder to see from here.
		return fmt.Errorf("refusing to broadcast an unsigned event for %s: a witness cannot "+
			"attest to an event it cannot verify", signerAID)
	}
	rootAID := signerAID
	if id, _ := s.Contacts.GetIdentity(); id != nil {
		rootAID = id.AID
	}
	kind := ClassifyAID(signerAID, rootAID)
	said := eventSAID(event)
	if said == "" {
		return fmt.Errorf("refusing to broadcast an event for %s that states no digest", signerAID)
	}
	// A key log that cannot be read leaves the list in force unknown. The event
	// still goes to the witnesses this agent has, and what comes back is kept,
	// but nothing is counted until the log can be read: a damaged rotation
	// must not leave the witnesses it cut in force.
	row, lerr := s.witnessing(signerAID, said, rawEvent)
	if lerr != nil {
		log.Printf("[witness] the key log of %s cannot be read, so receipts for %s are kept and not counted: %v",
			signerAID, said, lerr)
	}
	// The list a receipt's index is checked against; nil while the log cannot be read.
	designated := designatedIn(row)
	witnesses, err := s.witnessesToReach(kind, signerAID, row.Designated)
	if err != nil {
		return err
	}
	seq, _ := eventSeq(event)
	// Finalized against the identity's own threshold: the receipts it asked
	// for, not a floor that a smaller witness set can never reach. A log that
	// was read and designates nobody has its own threshold, 0.
	// While the log cannot be read nothing is counted and no toad is known, so
	// the threshold is the least that is ever met (one receipt); settle replaces
	// it with the log's own once the log can be read.
	threshold := 1
	if lerr == nil {
		threshold = s.thresholdFor(row)
	}
	s.begin(said, signerAID, seq, threshold, rawEvent)

	body := eventBody(signerAID, base64.StdEncoding.EncodeToString(rawEvent), cesrSigs)
	for _, w := range witnesses {
		url := witnessEventURL(w)
		s.background(func() { s.postWithRetry(ctx, url, body, said, w.AID, designated) })
	}
	s.background(func() { s.finalizeLoop(said) })
	return nil
}

// BringUpToDate sends each designated witness, in order, every event of
// signerAID's key log it does not hold yet, and keeps the receipts they
// return. A witness refuses an event that does not follow the last one it
// holds, so a key log some of whose events never reached its witnesses has to
// be sent from where each witness stopped, not one event at a time. Each
// witness is asked only for its tip, and one whose tip is not known is sent
// nothing this time.
//
// What a witness holds is judged by digest, never by sequence number alone
// (see heldTo). A witness whose tip names another event at a place of the log
// is sent the log's event at that place, and one whose tip is past the log's
// last event is sent that last event, which says nothing new to a witness
// that holds it and is answered with the receipt it gave. A witness that
// refuses either as a place already taken holds another event there: it is
// recorded (HeldOtherwiseBy), reported, sent nothing more, and not counted.
//
// It reports whether every designated witness is now known to hold the log
// through its last event, so a caller with nothing more to send can stop.
func (s *Service) BringUpToDate(ctx context.Context, signerAID string, events []SignedEvent, designated []string, threshold int) bool {
	if len(events) == 0 {
		return false
	}
	s.forgetOtherwiseExcept(signerAID, designated)
	known := s.designatedTargets(designated)
	s.keepAddressesOf(signerAID, events, designated, known)
	return s.bringUpToDate(ctx, signerAID, events, designated, known, threshold)
}

// bringUpToDate is BringUpToDate, with where each witness is reached given,
// and without forgetting what witnesses outside designated were found holding
// otherwise.
func (s *Service) bringUpToDate(ctx context.Context, signerAID string, events []SignedEvent, designated []string, known map[string]witnessTarget, threshold int) bool {
	kept, localTip := keptPlaces(events)
	// Only events past what every witness has confirmed can still be sent, so
	// only those are looked at here.
	lowest := localTip
	for _, key := range designated {
		if c := s.heldTo(signerAID, key, kept); c < lowest {
			lowest = c
		}
	}
	if localTip >= 0 && lowest >= localTip {
		return true
	}
	// Each event's receipts are counted against its threshold, so each has a
	// finalisation to count them on. The threshold is the one in force at the
	// event's own place in the log, not today's: an event from before a
	// rotation asked of its witnesses what the log said then.
	var logRaw [][]byte
	for _, e := range events {
		raw, err := base64.StdEncoding.DecodeString(e.RawBytesB64)
		if err != nil {
			logRaw = nil
			break
		}
		logRaw = append(logRaw, raw)
	}
	// One read of the log serves every event: its places and thresholds, and
	// the receipts kept for the rows that may be re-armed below.
	type pass struct {
		said string
		seq  int
		raw  []byte
		f    *FinalizationState
	}
	var todo []pass
	var rearmSAIDs []string
	for _, e := range events {
		raw, _ := base64.StdEncoding.DecodeString(e.RawBytesB64)
		var ev map[string]interface{}
		if json.Unmarshal(raw, &ev) != nil {
			continue
		}
		sn, serr := eventSeq(ev)
		if serr == nil && sn <= lowest {
			continue
		}
		said := eventSAID(ev)
		if said == "" {
			continue
		}
		f, _ := s.Store.GetFinalization(said)
		todo = append(todo, pass{said: said, seq: sn, raw: raw, f: f})
		if f != nil && f.State == FinalizeTimeout && f.ReceiptCount == 0 {
			rearmSAIDs = append(rearmSAIDs, said)
		}
	}
	atPlace := drivers.WitnessingByEvent(drivers.ValidateKELInput{AID: signerAID, RawEvents: logRaw, Receipts: s.heldReceipts(rearmSAIDs)})
	var rearm []rearmRow
	for _, p := range todo {
		if p.f == nil {
			at := threshold
			if row, ok := atPlace[p.said]; ok && row.Known {
				at = s.thresholdFor(row)
			}
			s.startFinalization(p.said, signerAID, p.seq, at, "", p.raw)
		} else if p.f.State == FinalizeTimeout && p.f.ReceiptCount == 0 {
			rearm = append(rearm, rearmRow{said: p.said, row: atPlace[p.said]})
		}
	}
	s.rearm(signerAID, rearm)
	var wg sync.WaitGroup
	for _, key := range designated {
		w, ok := known[key]
		if !ok {
			log.Printf("[witness] %s designates %s, which this agent has no address for", signerAID, key)
			continue
		}
		// A witness that has already confirmed holding the log as far as it
		// goes here is not asked again until there is more to send.
		if localTip >= 0 && s.heldTo(signerAID, key, kept) >= localTip {
			continue
		}
		wg.Add(1)
		sent := s.sendBegun(signerAID)
		go func(key string, w witnessTarget) {
			defer wg.Done()
			defer sent()
			// A witness whose tip is not known this time, because it did not
			// answer, answered too often, has no tip route or answered with
			// something that does not check out, is left for the next pass.
			// Sending it the whole log instead is what overruns a witness's
			// limits, and an older witness reads an event it holds as a
			// conflicting history.
			tip, ok := s.askTip(ctx, w, key, signerAID)
			if !ok {
				return
			}
			s.answeredFrom(signerAID, key, w)
			from := tip.SN + 1
			switch {
			case tip.SN < 0:
				s.heldNow(signerAID, key, -1, "")
			case localTip >= 0 && tip.SN > localTip:
				// The tip is of an event this log does not have, and says
				// nothing of the one at the log's last place. That one is sent
				// again: a witness that holds it answers with its receipt for
				// it, and one that holds another there refuses it.
				s.heldNow(signerAID, key, -1, "")
				from = localTip
			case kept[tip.SN] != tip.SAID:
				// Another event at a place of this log. The log's own event
				// there is sent, and the witness judges it.
				s.heldNow(signerAID, key, tip.SN, tip.SAID)
				from = tip.SN
			default:
				s.heldNow(signerAID, key, tip.SN, tip.SAID)
				s.otherwise.Delete(signerAID + "|" + key)
			}
			designatedAt := func(said string) []string {
				// A witness that took an event the log gives no list for (it
				// designates nobody, so this one is a bootstrap witness, or the
				// log cannot be read) still holds it, so its tip is confirmed
				// whatever place its receipt carries. Whether the receipt is kept
				// and counted is receive's rule, which holds it to the list.
				if at := designatedIn(atPlace[said]); len(at) > 0 {
					return at
				}
				return nil
			}
			recoveryTried := false
		sending:
			for _, e := range events {
				raw, err := base64.StdEncoding.DecodeString(e.RawBytesB64)
				if err != nil {
					return
				}
				var ev map[string]interface{}
				if json.Unmarshal(raw, &ev) != nil {
					return
				}
				if sn, err := eventSeq(ev); err != nil || sn < from {
					continue
				}
				// An event not yet signed ends this witness's pass. A witness
				// cannot verify it and refuses it, and every event after it
				// would be held back as a gap; it is sent once it is signed.
				sigs := store.ControllerSignaturesOf(e.Signatures, e.CesrSignature)
				if len(sigs) == 0 {
					return
				}
				said := eventSAID(ev)
				if said == "" {
					return
				}
				got, err := s.SendEventToWitness(ctx, witnessRoot(w), key, signerAID, e, designatedAt(said))
				if errors.Is(err, ErrNoReceipt) {
					continue // taken, and not a receipt to keep: the next event is still sent, as it always was
				}
				if errors.Is(err, ErrPlaceTaken) {
					sn, serr := eventSeq(ev)
					if serr != nil {
						return
					}
					// The kept log may have left the witness's below this place,
					// at a recovery rotation the witness has not seen: an event
					// after one is refused until the rotation itself is taken.
					// Looked for once a pass, and not again once the search was
					// finished and the finding made.
					if !recoveryTried && !s.foundOtherwise(signerAID, key, sn, said) {
						recoveryTried = true
						at, ok, judged := s.sendRecovery(ctx, w, key, signerAID, events, sn, designatedAt)
						if ok {
							from, tip = at+1, HeldTip{SN: at, SAID: kept[at]}
							goto sending
						}
						if !judged {
							return // nothing concluded: the next pass looks again
						}
					}
					held := ""
					if tip.SN == sn {
						held = tip.SAID
					}
					s.holdsAnother(signerAID, key, sn, said, held)
					return
				}
				if err != nil {
					log.Printf("[witness] %s did not take event %s of %s: %v", key, said, signerAID, err)
					return
				}
				if !got.Held {
					_ = s.receive(said, key, got.Receipt, raw)
					if sn, err := eventSeq(ev); err == nil {
						s.confirm(signerAID, key, sn, said)
					}
				}
			}
		}(key, w)
	}
	wg.Wait()
	if localTip < 0 || len(designated) == 0 {
		return false
	}
	for _, key := range designated {
		if s.heldTo(signerAID, key, kept) < localTip {
			return false
		}
	}
	return true
}

// rearmRow is a timed-out event with what the log says of it.
type rearmRow struct {
	said string
	row  drivers.EventWitnessing
}

// heldReceipts is the receipts kept for each of saids, in the form the key
// log's report counts them.
func (s *Service) heldReceipts(saids []string) map[string][]drivers.WitnessReceipt {
	out := map[string][]drivers.WitnessReceipt{}
	for _, said := range saids {
		held, _ := s.Contacts.GetWitnessReceipts(said)
		for _, h := range held {
			out[said] = append(out[said], drivers.WitnessReceipt{WitnessAID: h.WitnessAID, CesrSignature: h.CesrSignature})
		}
	}
	return out
}

// rearm gives events that timed out with no receipt at all another wait, so
// that sending them again (this pass does, to any witness whose tip is short
// of them) can finalize them: an event no designated witness ever held, as an
// old install's inception may be, is otherwise left timed out for good. Once
// per event per boot, and the new wait is the usual one, so a witness that
// stays silent costs one more try per start and no more.
//
// Every row is settled from the report the caller already read (one read of
// the log however many rows there are) and all of them share one wait.
func (s *Service) rearm(signerAID string, rows []rearmRow) {
	var armed []string
	s.receiptMu.Lock()
	for _, r := range rows {
		if _, again := s.rearmed.LoadOrStore(r.said, true); again {
			continue
		}
		f, _ := s.Store.GetFinalization(r.said)
		if f == nil || f.State != FinalizeTimeout || f.ReceiptCount != 0 {
			continue
		}
		var rerr error
		if !r.row.Known {
			rerr = fmt.Errorf("event %s cannot be read in the key log of %s", r.said, signerAID)
		}
		f.State = FinalizePending
		s.settleFrom(f, r.row, rerr, false)
		f.StartedAt = NowRFC3339()
		_ = s.Store.SaveFinalization(*f)
		if f.State != FinalizeFinalized {
			armed = append(armed, r.said)
		}
	}
	s.receiptMu.Unlock()
	if len(armed) > 0 {
		s.background(func() { s.finalizeBatch(signerAID, armed) })
	}
}

// finalizeBatch is finalizeLoop for events of one key log that share a
// deadline: one wait, one read of the log, each row settled from it.
func (s *Service) finalizeBatch(signerAID string, saids []string) {
	select {
	case <-time.After(finalizeWait):
	case <-s.stopping():
		return
	}
	var report map[string]drivers.EventWitnessing
	var rerr error
	if s.KeyLogOf == nil {
		rerr = ErrNoKeyLog
	} else if events, err := s.KeyLogOf(signerAID); err != nil {
		rerr = err
	} else if len(events) == 0 {
		rerr = fmt.Errorf("the key log of %s holds no events", signerAID)
	} else {
		report = drivers.WitnessingByEvent(drivers.ValidateKELInput{AID: signerAID, RawEvents: events, Receipts: s.heldReceipts(saids)})
	}
	var timedOut []FinalizationState
	s.receiptMu.Lock()
	for _, said := range saids {
		f, _ := s.Store.GetFinalization(said)
		if f == nil || f.State == FinalizeFinalized {
			continue
		}
		row, ok := report[said]
		err := rerr
		if err == nil && (!ok || !row.Known) {
			err = fmt.Errorf("event %s cannot be read in the key log of %s", said, signerAID)
		}
		s.settleFrom(f, row, err, true)
		if f.State != FinalizeFinalized {
			f.State = FinalizeTimeout
		}
		_ = s.Store.SaveFinalization(*f)
		if f.State == FinalizeTimeout {
			timedOut = append(timedOut, *f)
		}
	}
	s.receiptMu.Unlock()
	if s.OnEvent != nil {
		for _, f := range timedOut {
			s.OnEvent("witness_finalize_timeout", map[string]interface{}{
				"event_said": f.EventSAID, "receipt_count": f.ReceiptCount, "threshold": f.Threshold,
			})
		}
	}
}

// HoldsThreshold reports whether at least threshold of the designated witnesses
// are known to hold the log through its last event, so one of three gone for
// good does not keep a caller trying. A threshold of 0 asks for one. A witness
// holds that event when it was shown to hold the event with its digest
// (heldTo): one that holds another event at the same place is not counted.
func (s *Service) HoldsThreshold(signerAID string, events []SignedEvent, designated []string, threshold int) bool {
	if len(events) == 0 {
		return false
	}
	kept, tip := keptPlaces(events)
	if tip < 0 || kept[tip] == "" {
		return false
	}
	if threshold < 1 {
		threshold = 1
	}
	n := 0
	for _, key := range designated {
		if s.heldTo(signerAID, key, kept) >= tip {
			n++
		}
	}
	return n >= threshold
}

// HeldThrough settles whether at least threshold of the designated witnesses
// hold signerAID's log through its last event, for a caller about to conclude
// that they do not. It waits until no send of that identity's events is in
// flight, then asks each witness for its signed tip and believes that, so a
// witness that took the last event while a pass was counting is not counted as
// not holding it. It reports settled false, and holds nothing, when sends were
// still in flight when ctx ended: nothing is known then, and no try is to be
// counted.
//
// A tip counts only when it names the log's last event itself, place and
// digest. A tip naming another digest there is a witness that holds another
// event, and a tip past that place says nothing of the event at it: neither
// is counted here, and BringUpToDate settles both with the witness by sending
// it the event.
func (s *Service) HeldThrough(ctx context.Context, signerAID string, events []SignedEvent, designated []string, threshold int) (held, settled bool) {
	for s.sendsInFlight(signerAID) {
		select {
		case <-ctx.Done():
			return false, false
		case <-time.After(10 * time.Millisecond):
		}
	}
	if len(events) == 0 {
		return false, true
	}
	if s.HoldsThreshold(signerAID, events, designated, threshold) {
		return true, true
	}
	kept, last := keptPlaces(events)
	if last < 0 || kept[last] == "" {
		return false, true
	}
	for key, tip := range s.KelHeldBy(ctx, signerAID, designated) {
		if tip.SN == last && tip.SAID == kept[last] {
			s.confirm(signerAID, key, last, kept[last])
		}
	}
	// A send that began while the tips were asked is not settled either.
	if s.sendsInFlight(signerAID) {
		return false, false
	}
	return s.HoldsThreshold(signerAID, events, designated, threshold), true
}

// BroadcastToDesignated sends an event to the witnesses an identity's own key
// log designates, found by their keys among this agent's witnesses and the
// service witnesses it can find, and keeps the receipts they return. Used for an identity
// that names its delegator's witnesses rather than ones chosen for it here.
func (s *Service) BroadcastToDesignated(ctx context.Context, signerAID string, rawEvent []byte, cesrSigs []string, designated []string, threshold int) error {
	var event map[string]interface{}
	if err := json.Unmarshal(rawEvent, &event); err != nil {
		return fmt.Errorf("the event to broadcast is not readable: %w", err)
	}
	if len(nonEmpty(cesrSigs)) == 0 {
		return fmt.Errorf("refusing to broadcast an unsigned event for %s", signerAID)
	}
	known := s.designatedTargets(designated)
	said := eventSAID(event)
	if said == "" {
		return fmt.Errorf("refusing to broadcast an event for %s that states no digest", signerAID)
	}
	seq, _ := eventSeq(event)
	s.begin(said, signerAID, seq, threshold, rawEvent)
	body := eventBody(signerAID, base64.StdEncoding.EncodeToString(rawEvent), cesrSigs)
	for _, key := range designated {
		w, ok := known[key]
		if !ok {
			log.Printf("[witness] %s designates %s, which this agent has no address for", signerAID, key)
			continue
		}
		sent := s.sendBegun(signerAID)
		if !s.background(func() {
			defer sent()
			s.postWithRetry(ctx, witnessEventURL(w), body, said, key, designated)
		}) {
			sent()
		}
	}
	s.background(func() { s.finalizeLoop(said) })
	return nil
}

type witnessTarget struct {
	AID string
	URL string
	// WitnessKey is the non-transferable identifier this witness signs receipts
	// with. Empty when it has not published one, in which case it can be asked
	// to witness but cannot be DESIGNATED — see DesignatableWitnesses.
	WitnessKey string
	Commercial bool
}

// ErrNoKeyLog is what witnessing answers when this agent keeps no key log to
// ask.
var ErrNoKeyLog = errors.New("this agent keeps no key log to read")

// witnessing is what the key log of aid says of one of its events, by the one
// rule for it (drivers.WitnessingOf): who is designated to witness it, how
// many receipts it needs, and how many of the receipts kept for it count. The
// event is judged at its own place in the log, so a rotation after it changes
// nothing about it.
//
// rawEvent is the event as published, for an event the log may not hold yet:
// it is read as the log's next one (drivers.AppendEvent), and refused when it
// is not, a rotation to a log with nothing before it or one that does not
// follow the last event. An event already in the log is not added again. Nil
// means the event is in the log already. An empty eventSAID means the last
// event of the log.
//
// An inception into a log with no events is read only if KeyLogOf answers an
// empty log. The core's does not: it answers an error for an identifier with no
// events, and its events are broadcast only once stored, so through the core an
// inception is witnessed as an event already in the log.
//
// An error means the answer is not known, never that it is empty: a log that
// cannot be read, an event that is not in it, or a witness threshold in it
// that cannot be read. A log that is read and designates nobody answers an
// empty list and the log's own threshold.
func (s *Service) witnessing(aid, eventSAID string, rawEvent []byte) (drivers.EventWitnessing, error) {
	if s.KeyLogOf == nil {
		return drivers.EventWitnessing{}, ErrNoKeyLog
	}
	events, err := s.KeyLogOf(aid)
	if err != nil {
		return drivers.EventWitnessing{}, err
	}
	if len(rawEvent) > 0 {
		if events, err = drivers.AppendEvent(events, rawEvent); err != nil {
			return drivers.EventWitnessing{}, err
		}
	}
	if len(events) == 0 {
		return drivers.EventWitnessing{}, fmt.Errorf("the key log of %s holds no events", aid)
	}
	if eventSAID == "" {
		last, perr := keri.ParseEvent(events[len(events)-1])
		if perr != nil {
			return drivers.EventWitnessing{}, fmt.Errorf("the last event of the key log of %s is not readable: %w", aid, perr)
		}
		eventSAID = last.SAID
	}
	// Only this event's receipts are read: the report walks the whole log for
	// the list and the threshold, and counts receipts for the event asked about.
	in := drivers.ValidateKELInput{AID: aid, RawEvents: events, Receipts: map[string][]drivers.WitnessReceipt{}}
	held, _ := s.Contacts.GetWitnessReceipts(eventSAID)
	for _, h := range held {
		in.Receipts[eventSAID] = append(in.Receipts[eventSAID],
			drivers.WitnessReceipt{WitnessAID: h.WitnessAID, CesrSignature: h.CesrSignature})
	}
	row, found := drivers.WitnessingOf(in, eventSAID)
	if !found {
		return drivers.EventWitnessing{}, fmt.Errorf("event %s is not in the key log of %s", eventSAID, aid)
	}
	if !row.Known {
		return drivers.EventWitnessing{}, fmt.Errorf("the key log of %s cannot be read as far as event %s", aid, eventSAID)
	}
	return row, nil
}

// witnessesToReach is every witness an event or record for aid should be sent
// to: the ones enrolledWitnesses gives (contacts, and the one default endpoint
// for a root with too few of them) plus every witness the identity's key log
// already designates and this agent can address. The second set is what keeps an
// identity founded with several witnesses reaching all of them; enrolledWitnesses
// alone answers only for what a NEW identity would be given.
func (s *Service) witnessesToReach(kind AidKind, aid string, designated []string) ([]witnessTarget, error) {
	out, err := s.enrolledWitnesses(kind, aid)
	if err != nil || len(designated) == 0 {
		return out, err
	}
	have := map[string]bool{}
	for _, t := range out {
		have[t.AID] = true
		if t.WitnessKey != "" {
			have[t.WitnessKey] = true
		}
	}
	known := s.designatedTargets(designated)
	for _, key := range designated {
		t, ok := known[key]
		if !ok || have[key] || have[t.AID] {
			continue
		}
		have[key], have[t.AID] = true, true
		out = append(out, t)
	}
	return out, nil
}

func (s *Service) enrolledWitnesses(kind AidKind, aid string) ([]witnessTarget, error) {
	contacts, err := s.Contacts.GetContacts()
	if err != nil {
		return nil, err
	}
	var out []witnessTarget
	for _, c := range contacts {
		if !c.IsWitness {
			continue
		}
		meta, _ := s.Store.GetContactMeta(c.AID)
		// A registered service provider counts as commercial whatever the
		// contact record says, because the registry is the declaration and the
		// flag is only a cache of one.
		commercial := meta != nil && meta.IsCommercial
		if !commercial && s.IsOfficialService != nil &&
			(s.IsOfficialService(c.AID) || s.IsOfficialService(c.OobiURL)) {
			commercial = true
		}
		if !ContactWitnessAllowedForAID(kind, commercial) {
			continue
		}
		// Peers of the same kind only. An organization witnessing an individual
		// would write that organization permanently into the individual's
		// founding event, which is public and cannot be amended away — see
		// PeerAllowedAcross. A dedicated witness service is not a peer
		// and is not subject to this.
		if !commercial && !s.peerWitnessAllowed(meta) {
			continue
		}
		if meta != nil && meta.WitnessStatus == StatusOffline {
			continue
		}
		// The contact's own witness key travels with it, because that — not the
		// contact identifier — is what an event names when it designates. A
		// contact whose key this agent has not learned can still be sent events
		// to witness; it just cannot be written into one.
		witnessKey := ""
		if meta != nil {
			witnessKey = meta.WitnessKey
		}
		out = append(out, witnessTarget{
			AID: c.AID, URL: c.OobiURL, WitnessKey: witnessKey, Commercial: commercial,
		})
	}
	// Top up with the one default bootstrap endpoint while there are too few
	// contacts to reach a threshold worth having. Appended rather than
	// preferred, so somebody with enough contacts of their own leans on those
	// and not on us — and so this contribution shrinks to nothing on its own as
	// contacts accumulate.
	//
	// Root identities only, and the reason is structural rather than a policy
	// choice: a pairwise AID exists BECAUSE there is a contact, so it never has
	// the problem bootstrap solves. Extending it there would also mean the same
	// operator witnessing every one of somebody's pairwise identities,
	// which is the correlation the pairwise design exists to prevent — witness
	// lists are public, and one operator seeing all of them could reassemble
	// the contact graph from its own logs.
	if kind == AidKindRoot {
		return withBootstrap(out, s.MaxWitnesses()), nil
	}

	// A pairwise AID reaches here with only commercial contacts, if any — the
	// eligibility gate drops the rest, because a distinctive contact set shared
	// across two pairwise AIDs would link them to one person. That gate is
	// right, but on its own it leaves a fresh identity's pairwise AIDs with no
	// witness at all, and an unwitnessed AID has nobody positioned to notice
	// duplicity. So take exactly one from the bootstrap pool.
	if len(out) == 0 {
		if w, ok := oneBootstrapFor(aid); ok {
			out = append(out, w)
		}
	}
	return out, nil
}

// designatedIn is the witness list a receipt's index is a place in, from the
// row the key log gives for its event (witnessing): the list in force at that
// event. Nil when the row is not known, which means the index is not checked
// here; a log that designates nobody is an empty list, which is checked, and
// no index fits it.
func designatedIn(row drivers.EventWitnessing) []string {
	if !row.Known {
		return nil
	}
	if row.Designated == nil {
		return []string{}
	}
	return row.Designated
}

// postWithRetry submits an event to one witness and records the receipt it
// returns.
//
// What is recorded is the receipt, not the fact that the request succeeded.
// Those were the same thing until now: a witness answering HTTP 200 counted
// towards the threshold and the reply was discarded, so "finalized" meant that
// some number of servers had responded — not that anybody had attested to
// anything. A witness returning 200 and no receipt finalised an event just as
// well as one that signed it.
func (s *Service) postWithRetry(ctx context.Context, url string, body []byte, eventSAID, witnessAID string, designated []string) {
	// Its own time, not the caller's: every caller starts this in the
	// background and returns, and a caller that cancels its context on return
	// cancelled the post before it reached the witness.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	resp, err := s.PostEvent(s.ownersLocalAllowed(ctx, url), url, body)
	if err != nil {
		// The wait before the second attempt ends when the service stops, so a
		// post that is retrying does not hold Stop for the whole delay. Nothing
		// is recorded about the witness then: it was not tried, it did not fail.
		retry := time.NewTimer(BroadcastRetryDelay)
		select {
		case <-retry.C:
		case <-s.stopping():
			retry.Stop()
			return
		}
		select {
		case <-s.stopping():
			return
		default:
		}
		resp, err = s.PostEvent(s.ownersLocalAllowed(ctx, url), url, body)
	}
	if err != nil {
		log.Printf("[witness] broadcast to %s failed: %v", witnessAID, err)
		s.incrementOffline(witnessAID)
		return
	}

	// The reply is read, not assumed.
	//
	// What stood here threw the response away and counted a receipt because the
	// POST returned 2xx. So the threshold was met by HTTP status: a witness that
	// accepted the event and signed nothing, or signed something else, or was
	// not the witness we addressed, counted exactly the same as one that
	// witnessed properly. The signature was then stored as an empty string,
	// which is what the counting was supposedly built on.
	//
	// A receipt that does not check out is worse than a witness being down,
	// because being down is visible in the count and a bad receipt is not.
	rawEvent := rawEventOf(body)
	sig, wit, verr := ReceiptFromResponse(resp, rawEvent, eventSAID, designated)
	if verr != nil {
		log.Printf("[witness] %s answered but its receipt does not check out: %v", witnessAID, verr)
		return
	}
	if wit != witnessAID {
		// The witness we asked is the witness the identity designated. One that
		// answers under another name may be perfectly honest and is still not
		// the one this threshold is counting.
		log.Printf("[witness] asked %s for a receipt and %s answered; not counted", witnessAID, wit)
		return
	}
	_ = s.receive(eventSAID, witnessAID, sig, rawEvent)
}

// ReceiptFromResponse pulls a verified receipt out of a witness's reply.
//
// A witness is named by a non-transferable identifier, so the identifier IS the
// key this checks against — there is nothing to fetch and nothing that could
// answer the fetch wrongly.
func ReceiptFromResponse(resp map[string]interface{}, rawEvent []byte, eventSAID string, designated []string) (sig, witnessAID string, err error) {
	if resp == nil {
		return "", "", fmt.Errorf("the witness returned nothing to check")
	}
	sig, _ = resp["cesr_signature"].(string)
	witnessAID, _ = resp["witness_aid"].(string)
	if sig == "" || witnessAID == "" {
		return "", "", fmt.Errorf("the reply carries no signed receipt")
	}
	if err := drivers.VerifyEventReceipt(witnessAID, rawEvent, eventSAID, sig, designated); err != nil {
		return "", "", err
	}
	return sig, witnessAID, nil
}

// receive keeps the receipt a witness returned for an event and counts it.
//
// A witness is counted once per event, however often its receipt arrives: a
// retry, a replay, or a witness answering twice never adds to the count, or one
// witness could reach the threshold alone. The count is not added to. It is
// taken from the receipts kept, by the one rule the key log is judged by
// (witnessing), against the list in force at the event's own place in the log.
//
// A receipt from a witness the log does not designate at that event is refused:
// neither kept nor counted. When the log cannot be read the receipt is kept and
// nothing is counted, for when it can be. A receipt already held for the same
// witness stays unless it does not count (a receipt kept while the log could
// not be read, which the log turns out not to take), and is then replaced by
// this one, so a bad one kept early never locks its witness out.
//
// rawEvent is the event as published, which the log may not hold yet.
func (s *Service) receive(eventSAID, witnessAID, cesrSig string, rawEvent []byte) error {
	// Held under a lock so two arrivals of the same receipt cannot both see it
	// as new.
	s.receiptMu.Lock()
	defer s.receiptMu.Unlock()
	f, _ := s.Store.GetFinalization(eventSAID)
	// Whose log the event is in: its finalization says, and an event with none
	// says itself.
	var signerAID string
	if f != nil {
		signerAID = f.SignerAID
	} else if ev, perr := keri.ParseEvent(rawEvent); perr == nil {
		signerAID = ev.Identifier
	}
	row, lerr := s.witnessing(signerAID, eventSAID, rawEvent)
	if lerr == nil && !drivers.Designates(row.Designated, witnessAID) {
		log.Printf("[witness] receipt from %s for %s not kept: it is not a witness the key log designates there", witnessAID, eventSAID)
		return fmt.Errorf("%s is not a witness the key log designates for this event", witnessAID)
	}
	if f == nil {
		return nil
	}
	// A receipt signed over the event is kept only with the event it was checked
	// against, and only if its index is a place in the list in force at the event
	// (the index sits outside what the witness signed, so a copy of a genuine
	// receipt can carry another). Where the log cannot be read the index is
	// checked where the log is judged.
	if len(rawEvent) > 0 {
		var at []string
		if lerr == nil {
			at = designatedIn(row)
		}
		if err := drivers.VerifyEventReceipt(witnessAID, rawEvent, eventSAID, cesrSig, at); err != nil {
			log.Printf("[witness] receipt from %s for %s not counted: %v", witnessAID, eventSAID, err)
			return err
		}
	}
	held, _ := s.Contacts.GetWitnessReceipts(eventSAID)
	for _, h := range held {
		if drivers.Designates([]string{h.WitnessAID}, witnessAID) && (lerr != nil || drivers.Designates(row.Counted, witnessAID)) {
			return nil
		}
	}
	// Counted only once it is kept, so the count never runs ahead of the
	// receipts anyone can be shown.
	if err := s.Contacts.SaveWitnessReceipt(store.WitnessReceiptRecord{
		EventSAID: eventSAID, WitnessAID: witnessAID, CesrSignature: cesrSig, Event: rawEvent,
	}); err != nil {
		log.Printf("[witness] receipt from %s for %s not kept: %v", witnessAID, eventSAID, err)
		return err
	}
	s.settle(f, rawEvent)
	_ = s.Store.SaveFinalization(*f)
	return nil
}

// settle sets a finalization's count to the receipts that count now, and its
// state to match. A count taken from the receipts, not added to, is what lets
// an event broadcast again keep the receipts it already has: a witness already
// held is not counted twice, so a count that restarted at 0 would never reach
// the threshold. rawEvent is the event as published when it may not be in the
// key log yet, else nil.
//
// When the key log cannot be read now, nothing is counted: the receipts stay
// kept, for when it can be.
func (s *Service) settle(f *FinalizationState, rawEvent []byte) {
	row, err := s.witnessing(f.SignerAID, f.EventSAID, rawEvent)
	s.settleFrom(f, row, err, false)
}

// settleKeeping is settle for a row whose event is read from the log alone (the
// deadline and the startup sweep): when the log cannot be read, or does not
// hold the event, the row keeps the count, threshold and state it had, so a
// partial row with real receipts does not time out reporting none.
func (s *Service) settleKeeping(f *FinalizationState) {
	row, err := s.witnessing(f.SignerAID, f.EventSAID, nil)
	s.settleFrom(f, row, err, true)
}

// settleFrom is settle given the witnessing report already read for the event
// (the sweep reads a key log once for all its events). err is why the report
// could not be had. With keep, an unreadable report leaves the row as it is;
// without, nothing is counted against a log that cannot be read.
func (s *Service) settleFrom(f *FinalizationState, row drivers.EventWitnessing, err error, keep bool) {
	if err != nil && keep {
		return
	}
	f.ReceiptCount = 0
	if err == nil {
		f.ReceiptCount = row.Verified
		// Always the log's own toad, never one stored when the event was sent.
		f.Threshold = s.thresholdFor(row)
	}
	f.UpdatedAt = NowRFC3339()
	switch {
	// Zero of zero is met: a log that asks no witness for a receipt (bt 0) has
	// nothing to wait for, so it is finalized, not pending for ever.
	case f.ReceiptCount >= f.Threshold && (f.ReceiptCount > 0 || f.Threshold == 0):
		f.State = FinalizeFinalized
	case f.ReceiptCount > 0:
		f.State = FinalizePartial
	case f.State == FinalizeTimeout:
		// A wait that ended with nothing stays ended: turning it pending would
		// leave a row with no timer behind it, and would hide it from rearm,
		// which takes only timed-out rows.
	default:
		f.State = FinalizePending
	}
}

// begin records that an event is being sent to its witnesses, keeping the
// receipts already held for it (a re-broadcast of an event some witnesses have
// already receipted) and when it was first sent.
func (s *Service) begin(eventSAID, signerAID string, seq, threshold int, rawEvent []byte) {
	startedAt := ""
	if old, _ := s.Store.GetFinalization(eventSAID); old != nil {
		startedAt = old.StartedAt
	}
	s.startFinalization(eventSAID, signerAID, seq, threshold, startedAt, rawEvent)
}

// startFinalization saves the finalization of an event with the count of the
// receipts kept for it (see settle).
func (s *Service) startFinalization(eventSAID, signerAID string, seq, threshold int, startedAt string, rawEvent []byte) {
	s.receiptMu.Lock()
	defer s.receiptMu.Unlock()
	if startedAt == "" {
		startedAt = NowRFC3339()
	}
	f := FinalizationState{EventSAID: eventSAID, SignerAID: signerAID, SequenceNum: seq, Threshold: threshold, StartedAt: startedAt, State: FinalizePending}
	s.settle(&f, rawEvent)
	_ = s.Store.SaveFinalization(f)
}

// RecountReceipts brings an event's finalization, if it has one, in line with
// the receipts kept for it, for a receipt that was kept without passing through
// receive (one submitted to the core's own receipt route). The event is
// counted at its own place in the key log, wherever the log has got to since.
func (s *Service) RecountReceipts(eventSAID string) {
	s.receiptMu.Lock()
	defer s.receiptMu.Unlock()
	f, _ := s.Store.GetFinalization(eventSAID)
	if f == nil {
		return
	}
	s.settle(f, nil)
	_ = s.Store.SaveFinalization(*f)
}

// rawEventOf is the event bytes inside a body made by eventBody: what a
// receipt is of, and so what it is counted against.
func rawEventOf(body []byte) []byte {
	var b struct {
		EventB64 string `json:"event_b64"`
	}
	if json.Unmarshal(body, &b) != nil {
		return nil
	}
	raw, _ := base64.StdEncoding.DecodeString(b.EventB64)
	return raw
}

// finalizeWait is FinalizeWaitDuration; a variable so a test need not wait it out.
var finalizeWait = FinalizeWaitDuration

func (s *Service) finalizeLoop(eventSAID string) {
	select {
	case <-time.After(finalizeWait):
	case <-s.stopping():
		// Stopping: the timeout is not recorded, so the finalization stays
		// pending in the store. SettleUnfinalized picks it up at the next start.
		return
	}
	// Re-settled before deciding: the log may have become readable, or its
	// toad changed, since the receipts were kept, and the count and threshold
	// stored are only as fresh as the last settle.
	s.receiptMu.Lock()
	f, _ := s.Store.GetFinalization(eventSAID)
	if f == nil || f.State == FinalizeFinalized {
		s.receiptMu.Unlock()
		return
	}
	s.settleKeeping(f)
	if f.State != FinalizeFinalized {
		f.State = FinalizeTimeout
	}
	_ = s.Store.SaveFinalization(*f)
	s.receiptMu.Unlock()
	if f.State == FinalizeTimeout && s.OnEvent != nil {
		s.OnEvent("witness_finalize_timeout", map[string]interface{}{
			"event_said": eventSAID, "receipt_count": f.ReceiptCount, "threshold": f.Threshold,
		})
	}
}

// settledFromLogKey is the witness config key recording that every finalization
// stored before its threshold came from the log has been settled once.
const settledFromLogKey = "finalizations_settled_from_log"

// StartSettlingUnfinalized runs SettleUnfinalized in the background, counted
// so that Wait covers it and Stop ends it.
func (s *Service) StartSettlingUnfinalized() {
	s.background(func() { s.SettleUnfinalized() })
}

// SettleUnfinalized re-settles finalizations that never finalized, against
// their own key logs. Rows stored before the threshold came from the log hold
// the cap's majority and stay wrong for good otherwise: nothing re-reads them,
// and a broadcast skips an event that already has a row.
//
// Rows are grouped by signer and each key log is read once and walked once
// (drivers.WitnessingByEvent), however many rows it has. The first run settles
// every row not finalized and records a marker; later runs look only at
// pending and partial rows, which are the ones a restart interrupts. A signer
// whose log cannot be read is left as it is. Returns how many rows were
// settled. It is meant to run in the background, never in the start path.
func (s *Service) SettleUnfinalized() int {
	if s.KeyLogOf == nil {
		return 0
	}
	rows, err := s.Store.ListUnfinalized()
	if err != nil {
		log.Printf("[witness] could not list unfinalized events: %v", err)
		return 0
	}
	done, _ := s.Store.GetConfig(settledFromLogKey)
	first := done == ""
	bySigner := map[string][]string{}
	for _, f := range rows {
		if first || f.State == FinalizePending || f.State == FinalizePartial {
			bySigner[f.SignerAID] = append(bySigner[f.SignerAID], f.EventSAID)
		}
	}
	n := 0
	for signer, saids := range bySigner {
		select {
		case <-s.stopping():
			return n
		default:
		}
		events, err := s.KeyLogOf(signer)
		if err != nil || len(events) == 0 {
			continue
		}
		in := drivers.ValidateKELInput{AID: signer, RawEvents: events, Receipts: s.heldReceipts(saids)}
		report := drivers.WitnessingByEvent(in)
		for _, said := range saids {
			s.receiptMu.Lock()
			cur, _ := s.Store.GetFinalization(said)
			if cur != nil && cur.State != FinalizeFinalized {
				row, ok := report[said]
				var rerr error
				if !ok || !row.Known {
					rerr = fmt.Errorf("event %s cannot be read in the key log of %s", said, signer)
				}
				// A receipt kept since the report was made is not in it, and
				// settling from it would write a lower count over the receipt.
				// A receipt arriving through receive is kept under this lock,
				// so the receipts read here are the ones the count is of.
				if held, _ := s.Contacts.GetWitnessReceipts(said); len(held) != len(in.Receipts[said]) {
					row, rerr = s.witnessing(signer, said, nil)
				}
				before := *cur
				s.settleFrom(cur, row, rerr, true)
				if *cur != before {
					_ = s.Store.SaveFinalization(*cur)
					n++
				}
			}
			s.receiptMu.Unlock()
		}
	}
	if first {
		_ = s.Store.SetConfig(settledFromLogKey, NowRFC3339())
	}
	return n
}

// EvaluateRequest implements C7 inbound witness request handling.
func (s *Service) EvaluateRequest(reqAID, reqOOBI, reqBackend string) (bool, string) {
	if reqBackend == BackendMobile || strings.EqualFold(reqBackend, "phone") {
		return false, "mobile_backend"
	}
	if !IsBackendEligible(reqBackend) && reqBackend != "" {
		return false, "ineligible_backend"
	}
	outgoing, _ := s.Store.CountWitnessingFor()
	if outgoing >= MaxOutgoingWitnessing {
		return false, "capacity_full"
	}
	contact, _ := s.Contacts.GetContact(reqAID)
	if contact != nil && !IsContactWitnessEligible(*contact) {
		return false, "contact_ineligible"
	}
	return true, ""
}

// RecordHeartbeatResult applies C8 health gate (HR1).
func (s *Service) RecordHeartbeatResult(contactAID string, ok bool) {
	meta, _ := s.Store.GetContactMeta(contactAID)
	if meta == nil {
		return
	}
	meta.LastHealthCheck = NowRFC3339()
	if ok {
		meta.OfflineCount = 0
		if meta.WitnessStatus == StatusOffline {
			meta.WitnessStatus = StatusOnline
			// Back, so resume relying on it.
			//
			// Dropping was never a removal: the key log went on designating this
			// witness throughout, so resuming costs nothing and clears the
			// disagreement between what this agent does and what its own log
			// says. Without this, dropping was automatic and permanent while
			// restoring needed a fresh enrolment exchange — so one bad night
			// cost a witness for good.
			s.resumeWitness(contactAID)
		}
	} else {
		meta.OfflineCount++
		if meta.OfflineCount >= OfflineFailureThreshold {
			meta.WitnessStatus = StatusOffline
			s.dropWitness(contactAID)
		}
	}
	_ = s.Store.SaveContactMeta(*meta)
}

// setIsWitness says whether a contact is relied on as a witness. It never brings
// back one that was removed: that is store.ErrNoSuchContact.
func (s *Service) setIsWitness(contactAID string, is bool) error {
	return s.Contacts.ChangeContact(contactAID, func(c *store.ContactRecord) error {
		c.IsWitness = is
		return nil
	})
}

// dropWitness stops relying on a witness that is no longer answering.
//
// This changes what THIS agent does; it does not change what the identity has
// published. The designated set lives in the key log and can only be amended by
// a rotation, so until one happens the log still names this witness and a
// verifier still expects receipts from it — receipts that will not come, so the
// threshold cannot be met.
//
// Reported for exactly that reason. Falling silently out of step with one's own
// published log is the failure worth avoiding: the agent believes it has three
// witnesses, the log says four, and nobody notices until a verification fails
// for a reason nothing explains.
func (s *Service) dropWitness(contactAID string) {
	if err := s.setIsWitness(contactAID, false); err != nil {
		if !errors.Is(err, store.ErrNoSuchContact) {
			log.Printf("[witness] %s is not answering and could not be dropped: %v", contactAID, err)
		}
		return
	}
	if meta, _ := s.Store.GetContactMeta(contactAID); meta != nil && meta.WitnessKey != "" {
		s.noteDesignationDrift(contactAID, meta.WitnessKey)
	}
	if s.OnEvent != nil {
		s.OnEvent("witness_dropped_health", map[string]interface{}{"contact_aid": contactAID})
	}
	s.background(s.trySelfHeal)
}

func (s *Service) incrementOffline(contactAID string) {
	meta, _ := s.Store.GetContactMeta(contactAID)
	if meta == nil {
		meta = &ContactMeta{ContactAID: contactAID, BackendType: BackendDesktop}
	}
	meta.OfflineCount++
	if meta.OfflineCount >= OfflineFailureThreshold {
		meta.WitnessStatus = StatusOffline
		s.dropWitness(contactAID)
	}
	_ = s.Store.SaveContactMeta(*meta)
}

func (s *Service) ActiveWitnessCount() int {
	contacts, _ := s.Contacts.GetContacts()
	n := 0
	for _, c := range contacts {
		if !c.IsWitness {
			continue
		}
		meta, _ := s.Store.GetContactMeta(c.AID)
		if meta != nil && meta.WitnessStatus == StatusOffline {
			continue
		}
		n++
	}
	return n
}

// TrySelfHeal implements C9.
func (s *Service) trySelfHeal() {
	if s.ActiveWitnessCount() >= TargetContactWitnesses {
		return
	}
	since := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	attempts, _ := s.Store.CountSelfHealAttemptsSince(since)
	if attempts >= SelfHealMaxPerHour {
		return
	}
	contacts, _ := s.Contacts.GetContacts()
	for _, c := range contacts {
		if c.IsWitness || !IsContactWitnessEligible(c) {
			continue
		}
		last, _ := s.Store.LastSelfHealAttempt(c.AID)
		if last != "" {
			t, err := time.Parse(time.RFC3339, last)
			if err == nil && time.Since(t) < SelfHealCooldown {
				continue
			}
		}
		meta, _ := s.Store.GetContactMeta(c.AID)
		bt := BackendDesktop
		if meta != nil && meta.BackendType != "" {
			bt = meta.BackendType
		}
		if !IsBackendEligible(bt) {
			continue
		}
		_ = s.Store.RecordSelfHealAttempt(c.AID, NowRFC3339())
		_ = s.SendWitnessRequest(context.Background(), c.AID)
		break
	}
}

// BuildStatus implements the status interface.
func (s *Service) BuildStatus() (*StatusResponse, error) {
	contacts, err := s.Contacts.GetContacts()
	if err != nil {
		return nil, err
	}
	outgoing, _ := s.Store.CountWitnessingFor()
	resp := &StatusResponse{
		ActiveCount: s.ActiveWitnessCount(), Threshold: s.Threshold(),
		MaxWitnesses: s.MaxWitnesses(), OutgoingCapacity: MaxOutgoingWitnessing,
		OutgoingUsed: outgoing, BackendType: s.BackendType,
		WitnessCapacityOK: outgoing < MaxOutgoingWitnessing,
	}
	// The identity's own threshold, from its log: what it asked its witnesses
	// for, which is what a verifier holds it to. The configured value is only
	// reported when the log cannot be read.
	if own, ok := s.ownThreshold(); ok {
		resp.Threshold = own
	}
	for _, c := range contacts {
		if c.IsWitness {
			entry := WitnessEntry{AID: c.AID, Alias: c.Alias, Class: ClassPeer}
			if meta, _ := s.Store.GetContactMeta(c.AID); meta != nil {
				entry.BackendType = meta.BackendType
				entry.Status = meta.WitnessStatus
				entry.IsMutual = meta.IsMutual
				entry.IsCommercial = meta.IsCommercial
				entry.Class = ClassOf(meta.IsCommercial)
				entry.OfflineCount = meta.OfflineCount
				entry.LastReceiptAt = meta.LastReceiptAt
			}
			resp.YourWitnesses = append(resp.YourWitnesses, entry)
		}
	}
	// witnessing for others from distinct signer_aids in kel store
	metaList, _ := s.Store.ListContactMeta()
	_ = metaList
	return resp, nil
}

// witnessEndpointURL is where a witness accepts endpoint records. Separate from
// the event path because these are replies rather than key events, and a
// witness should be free to treat them differently — not least by serving them
// back to somebody asking where this identity currently is.
// Two kinds of witness answer on two different paths.
//
// A contact witnessing for somebody is an Identity Agent, and everything an
// Identity Agent serves sits under /api. A commercial witness is a service
// built for the one job and serves the witness protocol at the root. Posting an
// agent's path to a service — which is what happened until now — reaches a
// route that does not exist, so every event sent to the bootstrap pool was
// answered 404 and no receipt ever came back. Nothing reported it, because a
// witness that does not answer is indistinguishable from one that is down, and
// the broadcast is deliberately tolerant of that.
func witnessBase(oobi string) string {
	base := oobi
	if idx := strings.Index(oobi, "/public/oobi/"); idx != -1 {
		base = oobi[:idx]
	}
	return strings.TrimRight(base, "/")
}

func witnessPathPrefix(commercial bool) string {
	if commercial {
		return ""
	}
	return "/api"
}

// witnessRoot is the base [witnessEventURL] and the witness's other routes
// resolve against, ending in a slash.
func witnessRoot(t witnessTarget) string {
	return witnessBase(t.URL) + witnessPathPrefix(t.Commercial) + "/"
}

func witnessEndpointURL(t witnessTarget) string {
	return witnessBase(t.URL) + witnessPathPrefix(t.Commercial) + "/witness/endpoint"
}

func witnessEventURL(t witnessTarget) string {
	return witnessBase(t.URL) + witnessPathPrefix(t.Commercial) + "/witness/event"
}

func strconvAtoi(v string, def int) (int, error) {
	if v == "" {
		return def, nil
	}
	var n int
	_, err := fmt.Sscanf(v, "%d", &n)
	if err != nil {
		return def, err
	}
	return n, nil
}

// PublishEndpointRecord sends a signed endpoint reply to an AID's witnesses.
//
// This is what makes a relay address disposable. An OOBI handed to somebody
// persists in their store long after the address stops working, so when a relay
// is left or an allocation expires, every counterparty holding that string is
// stranded — the relationship breaks from an infrastructure change neither
// party made. Publishing where this identity currently is, to the witnesses
// named in its KEL, gives a stranded counterparty somewhere stable to ask.
//
// Deliberately NOT BroadcastEvent. An endpoint record is a reply, not a key
// event: it has no sequence number, takes no place in the KEL, and there is
// nothing for a receipt threshold to mean. Running it through finalization
// would invent a pending state that never resolves. What matters here is
// reaching the witnesses, not agreeing with them.
//
// Reaching SOME witnesses is success. A counterparty needs one that answers,
// not a quorum — and refusing to publish because one operator is down would
// leave the address stale everywhere, which is the failure being prevented.
func (s *Service) PublishEndpointRecord(ctx context.Context, signerAID string, record map[string]interface{}) error {
	rootAID := signerAID
	if id, _ := s.Contacts.GetIdentity(); id != nil {
		rootAID = id.AID
	}
	kind := ClassifyAID(signerAID, rootAID)
	row, lerr := s.witnessing(signerAID, "", nil)
	if lerr != nil && !errors.Is(lerr, ErrNoKeyLog) {
		// Nothing is counted here, so the endpoint record still goes to the
		// witnesses this agent has; it just cannot add the ones the log names.
		log.Printf("[witness] the key log of %s cannot be read, so its endpoint record goes to enrolled witnesses only: %v", signerAID, lerr)
	}
	witnesses, err := s.witnessesToReach(kind, signerAID, row.Designated)
	if err != nil {
		return err
	}
	if len(witnesses) == 0 {
		// Worth reporting rather than passing silently: an identity with no
		// witnesses has nowhere to publish, so a changed address will strand
		// every counterparty it was ever given to.
		return fmt.Errorf("no witnesses for %s — a changed address cannot be published", signerAID)
	}

	body, err := json.Marshal(map[string]interface{}{"aid": signerAID, "record": record})
	if err != nil {
		return fmt.Errorf("marshal endpoint record: %w", err)
	}

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		delivered int
	)
	for _, w := range witnesses {
		wg.Add(1)
		go func(target witnessTarget) {
			defer wg.Done()
			if _, perr := s.PostEvent(s.ownersLocalAllowed(ctx, witnessEndpointURL(target)), witnessEndpointURL(target), body); perr != nil {
				log.Printf("[witness] endpoint record to %s failed: %v", target.AID, perr)
				return
			}
			mu.Lock()
			delivered++
			mu.Unlock()
		}(w)
	}
	wg.Wait()

	if delivered == 0 {
		return fmt.Errorf("endpoint record for %s reached none of its %d witnesses",
			signerAID, len(witnesses))
	}
	log.Printf("[witness] endpoint record for %s published to %d/%d witnesses",
		signerAID, delivered, len(witnesses))
	return nil
}

// delegatorApproves is the delegator of a delegated inception, when this agent
// witnesses for that delegator and holds, in its key log, the approval of
// exactly this inception.
func (s *Service) delegatorApproves(event map[string]interface{}) (string, bool) {
	if event["t"] != "dip" {
		return "", false
	}
	delegator, _ := event["di"].(string)
	aid, _ := event["i"].(string)
	said := eventSAID(event)
	if delegator == "" || aid == "" || said == "" {
		return "", false
	}
	dm, _ := s.Store.GetContactMeta(delegator)
	if dm == nil || !dm.WitnessingFor {
		return "", false
	}
	held, err := s.Store.GetKelEvents(delegator)
	if err != nil {
		return "", false
	}
	for _, e := range held {
		raw, err := base64.StdEncoding.DecodeString(e.RawBytesB64)
		if err != nil {
			continue
		}
		var ev map[string]interface{}
		if json.Unmarshal(raw, &ev) != nil {
			continue
		}
		seals, _ := ev["a"].([]interface{})
		for _, x := range seals {
			if seal, ok := x.(map[string]interface{}); ok && seal["i"] == aid && seal["s"] == "0" && seal["d"] == said {
				return delegator, true
			}
		}
	}
	return "", false
}

// alreadyHeld answers an event this witness already holds at seq: with its
// receipt when it is the same event, as a conflict when it is not.
// supersededHere is whether this witness holds the event as replaced by a
// recovery rotation.
func (s *Service) supersededHere(signerAID, said string) bool {
	gone, err := s.Store.GetSupersededKelEvents(signerAID)
	if err != nil {
		return false
	}
	for _, e := range gone {
		if e.EventSAID == said {
			return true
		}
	}
	return false
}

func (s *Service) alreadyHeld(signerAID string, seq int, said string) (map[string]interface{}, error) {
	held, err := s.Store.GetKelEvents(signerAID)
	if err != nil {
		return nil, err
	}
	for _, e := range held {
		if e.SequenceNum != seq {
			continue
		}
		if e.EventSAID != said {
			return nil, errPlaceTaken
		}
		rct, _ := s.Store.GetIssuedReceipt(signerAID, said)
		if rct == nil {
			return nil, fmt.Errorf("duplicate_sequence: held without a receipt")
		}
		var receipt map[string]interface{}
		_ = json.Unmarshal([]byte(rct.ReceiptJSON), &receipt)
		return map[string]interface{}{
			"event_said": said, "witness_aid": rct.WitnessAID, "sequence_number": seq,
			"receipt": receipt, "cesr_signature": rct.CesrSignature,
		}, nil
	}
	return nil, fmt.Errorf("duplicate_sequence")
}

// The operator's settings for witnessing the identities an identity this
// agent witnesses for has delegated (or declared its own, cover.go): on by
// default; "off" stops it, and a number caps how many one delegator may have
// witnessed, DefaultDelegatesMax when there is none set.
const (
	// DefaultDelegatesMax is how many identifiers one owner may have witnessed
	// when the operator has set no number: an owner makes one per utility app
	// and per machine of its own, so it is generous, and it is finite because an
	// owner an unbounded number of logs are held for is a disk to fill.
	DefaultDelegatesMax = 1024

	ConfigDelegates    = "witness.delegates"
	ConfigDelegatesMax = "witness.delegates_max"
	configDelegateOf   = "witness.delegate_of"
)

func (s *Service) delegateMap() map[string]string {
	out, _ := s.delegateMapRead()
	return out
}

// delegateMapRead is delegateMap, with err set when the store cannot be read.
func (s *Service) delegateMapRead() (map[string]string, error) {
	out := map[string]string{}
	raw, err := s.Store.GetConfig(configDelegateOf)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrStoreUnreadable, err)
	}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out, nil
}

func (s *Service) saveDelegateMap(m map[string]string) {
	raw, _ := json.Marshal(m)
	_ = s.Store.SetConfig(configDelegateOf, string(raw))
}

// delegateOf is the delegator a delegate is witnessed under, or "".
func (s *Service) delegateOf(aid string) string {
	return s.delegateMap()[aid]
}

// delegateOfRead is delegateOf, with err set when the store cannot be read.
func (s *Service) delegateOfRead(aid string) (string, error) {
	m, err := s.delegateMapRead()
	if err != nil {
		return "", err
	}
	return m[aid], nil
}

func (s *Service) recordDelegate(aid, delegator string) {
	s.delegatesMu.Lock()
	defer s.delegatesMu.Unlock()
	m := s.delegateMap()
	m[aid] = delegator
	s.saveDelegateMap(m)
}

// configDelegatorsCovered are the identities whose agreement to be witnessed
// asked for their delegates to be witnessed too.
const configDelegatorsCovered = "witness.delegators_covered"

// agreeToDelegates records whether requester's agreement covers the
// identities it delegates.
func (s *Service) agreeToDelegates(requester string, covers bool) {
	s.delegatesMu.Lock()
	defer s.delegatesMu.Unlock()
	covered := map[string]bool{}
	if raw, err := s.Store.GetConfig(configDelegatorsCovered); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &covered)
	}
	if covers {
		covered[requester] = true
	} else {
		delete(covered, requester)
	}
	raw, _ := json.Marshal(covered)
	_ = s.Store.SetConfig(configDelegatorsCovered, string(raw))
}

// CoversDelegatesOf reports whether delegator's agreement asked for the
// identities it delegates to be witnessed too.
func (s *Service) CoversDelegatesOf(delegator string) bool { return s.delegatorCovered(delegator) }

// DelegatesWitnessedFor reports whether this witness will witness the
// identities delegator delegates: its agreement asked, and the operator has not
// switched delegate witnessing off.
func (s *Service) DelegatesWitnessedFor(delegator string) bool {
	if v, _ := s.Store.GetConfig(ConfigDelegates); strings.EqualFold(strings.TrimSpace(v), "off") {
		return false
	}
	return s.delegatorCovered(delegator)
}

func (s *Service) delegatorCovered(delegator string) bool {
	covered := map[string]bool{}
	if raw, err := s.Store.GetConfig(configDelegatorsCovered); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &covered)
	}
	return covered[delegator]
}

// delegatesAccepted reports whether another delegate of delegator may be
// witnessed: its agreement asked for it, and the operator's settings allow it.
func (s *Service) delegatesAccepted(delegator string) bool {
	if !s.delegatorCovered(delegator) {
		return false
	}
	if v, _ := s.Store.GetConfig(ConfigDelegates); strings.EqualFold(strings.TrimSpace(v), "off") {
		return false
	}
	v, _ := s.Store.GetConfig(ConfigDelegatesMax)
	max, err := strconv.Atoi(strings.TrimSpace(v))
	if v == "" || err != nil || max < 0 {
		max = DefaultDelegatesMax
	}
	n := 0
	for _, d := range s.delegateMap() {
		if d == delegator {
			n++
		}
	}
	return n < max
}

// dropDelegatesOf stops witnessing every identity delegator delegated.
func (s *Service) dropDelegatesOf(delegator string) {
	s.delegatesMu.Lock()
	defer s.delegatesMu.Unlock()
	m := s.delegateMap()
	for aid, d := range m {
		if d != delegator {
			continue
		}
		if meta, _ := s.Store.GetContactMeta(aid); meta != nil && meta.WitnessingFor {
			meta.WitnessingFor = false
			_ = s.Store.SaveContactMeta(*meta)
		}
		delete(m, aid)
		log.Printf("[witness] stopped witnessing %s, delegated by %s, which this agent no longer witnesses", aid, delegator)
	}
	s.saveDelegateMap(m)
}

// ownersLocalAllowed marks a POST as allowed to reach a local address when the
// URL is itself written as one: a local test agent or witness the owner named.
// A name is never allowed that way, and the address actually dialled is
// checked regardless.
func (s *Service) ownersLocalAllowed(ctx context.Context, rawURL string) context.Context {
	return context.WithValue(ctx, guardKey{}, LiteralIsLocal(hostOf(rawURL)))
}
