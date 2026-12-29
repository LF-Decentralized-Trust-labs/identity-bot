package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"identity-agent-core/didcomm"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/login"
	"identity-agent-core/store"
)

// The person's half of requests that reach them without a code to scan: this
// device asks each organisation the person owns what waits for them, reads and
// checks each request exactly as a scanned one is, and lists those that pass.
//
// A front end shows the list and opens a request by its address, through the
// scan's own decode and execute, so a request is approved the same way
// however it arrived.

// waitingAskTimeout is how long one organisation has for everything it is asked
// in one go: its proof, its list and the requests on it. A variable so a test
// can shorten it.
var waitingAskTimeout = settingOf(10 * time.Second)

// maxWaitingListBytes bounds the list read from an organisation.
const maxWaitingListBytes = 16 << 10

// Why an organisation's requests are not listed, or not all of them.
const (
	// waitingNoAnswer: no answer of its own came in time, or not a list, or not
	// every request on it. What waits there is not
	// known, which is never the same as nothing waiting.
	waitingNoAnswer = "no_answer"
	// waitingClocksDiffer: its clock and this device's are too far apart for
	// either to accept what the other makes.
	waitingClocksDiffer = "clocks_differ"
	// waitingNotChecked: it listed a request that did not pass this device's
	// checks, so it is not shown.
	waitingNotChecked = "not_checked"
)

// waitingRequest is one request that waits for this person, read and checked.
type waitingRequest struct {
	From     string `json:"from"`
	FromName string `json:"from_name"`
	Action   string `json:"action"`
	// Name is what is asked in a few words, or empty where the asker gave none.
	Name string `json:"name,omitempty"`
	// URL opens it, given to POST /api/scan/decode.
	URL     string `json:"url"`
	Expires string `json:"expires"`
}

// waitingTrouble is an asker whose requests are not all listed, and why.
type waitingTrouble struct {
	From     string `json:"from"`
	FromName string `json:"from_name"`
	Why      string `json:"why"`
}

type waitingRequests struct {
	Requests []waitingRequest `json:"requests"`
	Troubles []waitingTrouble `json:"troubles"`
}

// waitingAt is one organisation as it was last asked.
type waitingAt struct {
	mu     sync.Mutex
	asking chan struct{} // closed when the asking under way ends; nil when none is
	answer waitingRequests

	// verified is the requests already read and checked, by token: an Ask's
	// bytes never change. Used only by the asking under way.
	verified map[string]waitingRequest
}

// what is the organisation's answer to one asking, shared by everybody who
// asks while it is under way. It returns early if ctx ends.
func (at *waitingAt) what(ctx context.Context, ask func() waitingRequests) waitingRequests {
	at.mu.Lock()
	if at.asking == nil {
		done := make(chan struct{})
		at.asking = done
		go func() {
			answer := ask()
			at.mu.Lock()
			at.answer, at.asking = answer, nil
			at.mu.Unlock()
			close(done)
		}()
	}
	asking := at.asking
	at.mu.Unlock()
	select {
	case <-asking:
	case <-ctx.Done():
	}
	at.mu.Lock()
	defer at.mu.Unlock()
	return at.answer
}

type waitingAtKey struct{ organisation string }

// waitingToken is the form of an Ask's token.
var waitingToken = regexp.MustCompile(`^[0-9a-f]{32}$`)

// handleWaitingRequests is GET /api/waiting-requests: every request that waits
// for this person's answer, from every organisation they own, asked at once.
func (s *CoreServer) handleWaitingRequests(w http.ResponseWriter, r *http.Request) {
	agents, err := s.DataStore.ListAdoptedAgents()
	if err != nil {
		jsonError(w, "this device cannot read its record of the organisations it owns", http.StatusInternalServerError)
		return
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	all := waitingRequests{Requests: []waitingRequest{}, Troubles: []waitingTrouble{}}
	for _, a := range agents {
		if a.Standing == "" || a.OwnerAID == "" || a.SignsAsAID == "" {
			continue // named and not owned: nothing there waits for this person
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, _ := s.addonStates.m.LoadOrStore(waitingAtKey{a.SignsAsAID}, &waitingAt{})
			at := v.(*waitingAt)
			got := at.what(r.Context(), func() waitingRequests { return s.whatWaitsAt(a, at) })
			mu.Lock()
			defer mu.Unlock()
			all.Requests = append(all.Requests, got.Requests...)
			all.Troubles = append(all.Troubles, got.Troubles...)
		}()
	}
	wg.Wait()
	// The one that ends first is first.
	sort.Slice(all.Requests, func(i, j int) bool {
		a, b := all.Requests[i], all.Requests[j]
		return a.Expires < b.Expires || (a.Expires == b.Expires && a.URL < b.URL)
	})
	sort.Slice(all.Troubles, func(i, j int) bool { return all.Troubles[i].From < all.Troubles[j].From })
	jsonreply.Write(w, http.StatusOK, all)
}

// theOrganisation is an organisation this device owns, with what it takes to
// ask it something nobody else can read, answer or repeat.
type theOrganisation struct {
	aid, base string
	keys      didcomm.DID     // its messaging keys, proved under its key log
	key       []byte          // its signing key in force
	owner     *didcomm.KeySet // its owner's messaging keys, held here
	ctx       context.Context // ends when this asking does
	client    *http.Client
}

// gets asks the organisation for path as its owner, sealed to its own keys
// (POST /api/sealed). Its answer is sealed too, and is to this very question.
func (o *theOrganisation) gets(path string) (*SealedResult, error) {
	return o.asks(didcomm.SealedRequest{Method: http.MethodGet, Path: path})
}

func (o *theOrganisation) asks(req didcomm.SealedRequest) (*SealedResult, error) {
	res, err := didcomm.SendSealed(o.ctx, o.client, o.owner, &o.keys, o.base, req, newMessageID())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNotAnswered, err)
	}
	return res, nil
}

// whatWaitsAt is what the organisation a says waits for its owner, each
// request read and checked, or why that is not known.
func (s *CoreServer) whatWaitsAt(a store.AdoptedAgent, at *waitingAt) waitingRequests {
	_, name := ownerConsentNames(a.Label)
	trouble := func(why string) []waitingTrouble {
		return []waitingTrouble{{From: a.SignsAsAID, FromName: name, Why: why}}
	}
	within := waitingAskTimeout.get()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	client := siteClient(within, a.URL)
	defer client.CloseIdleConnections()
	o, err := s.theOrganisationAt(ctx, client, a)
	var tokens []string
	if err == nil {
		tokens, err = o.tokensThatWait()
		// It does not hold the messaging keys this device seals with, or holds
		// others. Somebody on the way can say so too, and then only has these
		// same keys given again.
		var refused *didcomm.SealedRefusal
		if errors.As(err, &refused) && refused.Status == http.StatusForbidden {
			if err = s.givesItsMessagingKeysTo(o); err == nil {
				tokens, err = o.tokensThatWait()
			}
			if err == nil {
				s.givesItsAddressTo(o)
			}
		}
	}
	if err != nil {
		log.Printf("[waiting-requests] what waits at %s is not known: %v", a.SignsAsAID, err)
		if errors.Is(err, errClocksDiffer) {
			return waitingRequests{Troubles: trouble(waitingClocksDiffer)}
		}
		return waitingRequests{Troubles: trouble(waitingNoAnswer)}
	}
	still := map[string]waitingRequest{}
	var got waitingRequests
	stopped := false
	for _, token := range tokens {
		if _, twice := still[token]; twice {
			continue
		}
		req, known := at.verified[token]
		if !known {
			if stopped {
				continue
			}
			req, err = s.aRequestThatWaits(o, token)
			if errors.Is(err, errNoLongerWaits) {
				continue
			}
			if errors.Is(err, errNotAnswered) {
				// Those already read are listed still, and the rest is read
				// next time.
				log.Printf("[waiting-requests] not every request at %s could be read: %v", a.SignsAsAID, err)
				got.Troubles = trouble(waitingNoAnswer)
				stopped = true
				continue
			}
			if err != nil {
				log.Printf("[waiting-requests] a request listed by %s is not shown: %v", a.SignsAsAID, err)
				got.Troubles = trouble(waitingNotChecked)
				continue
			}
		}
		if ends, err := time.Parse(time.RFC3339, req.Expires); err != nil || !time.Now().Before(ends) {
			continue
		}
		req.FromName = name // the owner may have renamed it since
		still[token] = req
		got.Requests = append(got.Requests, req)
	}
	at.verified = still
	return got
}

var (
	// errClocksDiffer is an organisation whose clock is further from this
	// device's than anything the two sign may be.
	errClocksDiffer = errors.New("this device's clock and the organisation's differ")
	// errNotAnswered is a question no answer of the organisation's came to.
	errNotAnswered = errors.New("the organisation did not answer")
	// errNoLongerWaits is a request that ended after it was listed.
	errNoLongerWaits = errors.New("the request has ended")
)

// theOrganisationAt has the organisation a prove, at the address this device
// has for it, which messaging keys are its own: under the key its verified log
// ends with, for a challenge made now (ADR-062).
//
// The address itself is not relied on. Whoever holds one the organisation has
// left, or passes everything on, can hand over these same keys, and can then
// neither read what is sealed to them nor answer it.
func (s *CoreServer) theOrganisationAt(ctx context.Context, client *http.Client, a store.AdoptedAgent) (*theOrganisation, error) {
	base := strings.TrimRight(a.URL, "/")
	o := &theOrganisation{aid: a.SignsAsAID, base: base, ctx: ctx,
		client: &http.Client{Transport: until{ctx, client.Transport}, CheckRedirect: client.CheckRedirect, Timeout: client.Timeout}}
	// The keys the organisation was given at its founding. Where this device
	// has lost them it makes others, only for an owner it signs for, and gives
	// them to the organisation when that does not know them.
	held, err := s.hasKeySet(a.OwnerAID)
	if err != nil {
		return nil, err
	}
	if !held {
		if _, no := s.anOwnerIdentityThatSigns(a.OwnerAID, &a.SignsAsAID); no != nil {
			return nil, errors.New(no.message)
		}
	}
	if o.owner, err = s.keySetFor(a.OwnerAID); err != nil {
		return nil, err
	}
	// key log not taken in: the organisation this person is an owner of, at the address they own it by.
	id, err := login.IdentityFromOOBI(o.client, o.base+"/public/oobi/"+o.aid, o.aid)
	if err != nil {
		return nil, err
	}
	events := make([]map[string]interface{}, 0, len(id.RawEvents))
	for _, raw := range id.RawEvents {
		var ev map[string]interface{}
		if err := json.Unmarshal(raw, &ev); err != nil {
			return nil, err
		}
		events = append(events, ev)
	}
	p, err := askForAKeyProof(o.client, o.base, o.aid)
	if err != nil {
		return nil, err
	}
	// Checked at the time the proof gives first: it answers a challenge made a
	// moment ago, so where only its time is wrong, the clocks differ.
	issued, err := time.Parse(didcomm.KeyProofIssuedLayout, p.answer.Issued)
	if err != nil {
		return nil, err
	}
	key := iacrypto.VerkeyQB64(id.Key)
	if err := p.check(events, key, issued); err != nil {
		return nil, err
	}
	if p.check(events, key, time.Now()) != nil {
		return nil, errClocksDiffer
	}
	o.keys, o.key = p.answer.DID, id.Key
	return o, nil
}

// givesItsMessagingKeysTo has the organisation o record the messaging keys
// this device seals with as its owner's: the request of ADR-094 Amendment 3,
// signed as the owner identity, which its gate takes from its owner alone.
func (s *CoreServer) givesItsMessagingKeysTo(o *theOrganisation) error {
	id, no := s.anOwnerIdentityThatSigns(o.owner.AID, &o.aid)
	if no != nil {
		return errors.New(no.message)
	}
	if why := s.whyNotAnchored(id, o.aid); why != "" {
		return errors.New(why)
	}
	did, err := o.owner.DID()
	if err != nil {
		return err
	}
	// Not its address: this is sent unsealed, to whoever turned it away.
	body, err := json.Marshal(map[string]any{"did": did})
	if err != nil {
		return err
	}
	seed, err := s.ownerIdentitySigningSeed(id)
	if err != nil {
		return err
	}
	defer clear(seed)
	return postAsTheOwner(o.client, o.base, "/api/didcomm/peers", body, id.AID, o.aid, seed)
}

// givesItsAddressTo tells the organisation o, sealed to its keys, where its
// owner's device can be reached, once it has taken the device's messaging keys
// again. The organisation keeps it only where it knows no address for its
// owner, so one it does not take is only logged.
func (s *CoreServer) givesItsAddressTo(o *theOrganisation) {
	if s.EndpointService == nil {
		return
	}
	at := s.EndpointService.CurrentURL()
	if !strings.HasPrefix(at, "https://") {
		return
	}
	did, err := o.owner.DID()
	if err != nil {
		return
	}
	body, err := json.Marshal(map[string]any{"did": did, "endpoint": at})
	if err != nil {
		return
	}
	res, err := o.asks(didcomm.SealedRequest{Method: http.MethodPost, Path: "/api/didcomm/peers",
		BodyB64: base64.StdEncoding.EncodeToString(body)})
	if err == nil && res.Status != http.StatusOK {
		err = fmt.Errorf("answered %d", res.Status)
	}
	if err != nil {
		log.Printf("[waiting-requests] %s was not told its owner's address: %v", o.aid, err)
	}
}

// until is a transport whose requests end when ctx does.
type until struct {
	ctx  context.Context
	next http.RoundTripper
}

func (u until) RoundTrip(r *http.Request) (*http.Response, error) {
	return u.next.RoundTrip(r.WithContext(u.ctx))
}

// tokensThatWait asks the organisation, as its owner, what waits.
func (o *theOrganisation) tokensThatWait() ([]string, error) {
	res, err := o.gets("/api/owner-consents")
	if err != nil {
		return nil, err
	}
	if res.Status != http.StatusOK {
		return nil, fmt.Errorf("the organisation did not answer with a list: %d", res.Status)
	}
	var in ownerConsentsWaiting
	if len(res.Body) > maxWaitingListBytes || json.Unmarshal(res.Body, &in) != nil || in.Waiting == nil {
		return nil, errors.New("the organisation's list cannot be read")
	}
	for _, t := range in.Waiting {
		if !waitingToken.MatchString(t) {
			return nil, errors.New("the organisation's list holds something that is no token")
		}
	}
	return in.Waiting[:min(len(in.Waiting), maxOwnerConsentsListed)], nil
}

// aRequestThatWaits reads the Ask at token from the organisation and checks it
// as a scanned one is before any screen.
//
// An Ask names the address the organisation publishes, which may be another
// than the one this device founded it at: a sealed machine is founded at its
// host's address and publishes its relay's. The request is listed at the
// address the Ask names, once the organisation's signature shows it named it,
// and that is where opening it reads it again. Nothing unsigned sends this
// device anywhere.
func (s *CoreServer) aRequestThatWaits(o *theOrganisation, token string) (waitingRequest, error) {
	res, err := o.gets("/i/" + token)
	switch {
	case err != nil:
		return waitingRequest{}, err
	case res.Status == http.StatusNotFound:
		return waitingRequest{}, errNoLongerWaits
	case res.Status != http.StatusOK || int64(len(res.Body)) > maxAskBytes:
		return waitingRequest{}, fmt.Errorf("the request cannot be read: %d", res.Status)
	}
	ask := res.Body
	if err := anAskReadsOneWay(ask); err != nil {
		return waitingRequest{}, err
	}
	if ok, err := login.VerifyAsk(ask, jsonStringField(ask, "sig"), o.key); err != nil || !ok {
		return waitingRequest{}, errors.New("it is not signed by the organisation's key")
	}
	if t, err := askActionType(ask); err != nil || t != ActionOwnerConsent {
		return waitingRequest{}, errors.New("not a request for the owner's approval")
	}
	if err := askExpiryFresh(ask, time.Now()); err != nil {
		return waitingRequest{}, err
	}
	published, itsOwn := strings.CutSuffix(jsonStringField(ask, "agent_oobi"), "/public/oobi/"+o.aid)
	if u, err := url.Parse(published); !itsOwn || err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return waitingRequest{}, errors.New("it does not name the organisation's own address")
	}
	at, err := parseAskPointer(published + "/i/" + token)
	if err != nil {
		return waitingRequest{}, err
	}
	at.AskBytes, at.T = ask, ActionOwnerConsent
	c, err := s.readOwnerConsent(at)
	if err != nil {
		return waitingRequest{}, err
	}
	return waitingRequest{From: c.ask.Agent, Action: ownerConsentAskHandler{}.Action(), Name: c.ask.Params.Name,
		URL: at.URL, Expires: c.ask.Expiry}, nil
}
