package server

// Owner consent, the asking half (owner_consent_types.go says what the pieces
// are): an add-on registers an act for a route it mounted; the owner, or a
// controller the owner authorised, asks for one exact request; this Identity
// Agent freezes it, signs an Ask of action 10 that carries it with its own key,
// keeps the Ask's exact bytes and serves them at /i/{token}, and keeps the Ask
// on disk until the owner answers it, it is withdrawn or declined, or it ends.
//
// Shaped on Ask action 9 (an_owner_ends_a_conversation_from_their_device.go),
// with two differences: the Ask is kept on disk, because what it runs changes
// the organisation and a restart must not forget an Ask that was running; and
// it is the organisation's own record of a request, so the owner and the
// controller read how it stands by its identifier rather than by a collector
// secret.

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/atomicfile"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/boundedread"
	"identity-agent-core/internal/jsonreply"
)

// The bounds on what an act may show the owner: what one screen holds, and
// nothing that could move or hide the words around it.
const (
	maxOwnerConsentLines    = 8
	maxOwnerConsentLineLen  = 300
	maxOwnerConsentLabelLen = 40
)

// maxPendingOwnerConsentsPerAsker is how many Asks one controller (or the
// owner) may have waiting at once, so nobody can bury the owner in them.
const maxPendingOwnerConsentsPerAsker = 5

// maxOwnerConsentsKept bounds the records kept, closed ones included. When
// it is reached, Asks that ended are forgotten to make room: the asker's own
// first, then those of an asker keeping more than its share, then others'
// that ended more than ownerConsentKeptAtLeast ago. Only Asks still open, and
// fresh outcomes of askers within their share, can leave none, and the
// owner's own asking is never refused for it (makeRoomLocked).
const maxOwnerConsentsKept = 256

// maxOwnerConsentsKeptPerAsker is the share of the kept Asks one asker may
// hold before its own ended Asks, however fresh, are forgotten to make room
// for another asker's (makeRoomLocked).
const maxOwnerConsentsKeptPerAsker = maxOwnerConsentsKept / 4

// ownerConsentKeptAtLeast is how long another asker's Ask is kept after it
// ended before it may be forgotten to make room, so the asker can read how it
// ended (makeRoomLocked).
const ownerConsentKeptAtLeast = 24 * time.Hour

// ownerConsentKeptFor is how long a closed or expired Ask is kept after it
// ended, so whoever asked can still read how it ended, and then forgotten.
const ownerConsentKeptFor = 30 * 24 * time.Hour

// ownerConsentsFile is where the Asks are kept, beside the other records.
const ownerConsentsFile = "owner_consents.json"

// manyOwnersRefusal is the answer while the organisation has more than one
// owner: one owner's signature is not yet enough to act for several.
const manyOwnersRefusal = "This organisation has more than one owner. Approving from the phone for several owners is coming."

// runConsented runs a consented request (owner_consent_replay.go). A variable
// so a test can see what would run without the gate's replay.
var runConsented = (*CoreServer).runConsentedRequest

// ownerConsentQueue is everything this Identity Agent keeps for owner consent:
// the registered acts, and the Asks, loaded from disk the first time they are
// needed after the process started.
type ownerConsentQueue struct {
	mu      sync.Mutex
	acts    map[string]OwnerConsentAct
	loaded  bool
	records map[string]*ownerConsentRecord // by ID
	// running is taken by the callback for the whole of checking an Ask
	// again and running it: one consented request runs at a time, so two
	// Asks over the same state cannot both pass the check of that state
	// before either has changed it.
	//
	// THE LIMIT (ADR-094, Limits): a handler that is slow, or hangs, holds
	// every other approval until it returns. There is no time limit on
	// purpose: the handler runs in this process, so a limit could end the
	// wait but not the handler, which would then finish after its Ask was
	// closed and change what was recorded as not carried out. Only an answer
	// the owner signed reaches this lock, and consents are rare; a handler an
	// act is registered for must return promptly.
	running sync.Mutex
}

// ownerConsentQueueKey is the queue's key among what the server keeps for
// its parts (addonStates): one queue per server, made when first asked for.
type ownerConsentQueueKey struct{}

func (s *CoreServer) ownerConsents() *ownerConsentQueue {
	if v, ok := s.addonStates.m.Load(ownerConsentQueueKey{}); ok {
		return v.(*ownerConsentQueue)
	}
	v, _ := s.addonStates.m.LoadOrStore(ownerConsentQueueKey{}, &ownerConsentQueue{
		acts: map[string]OwnerConsentAct{}, records: map[string]*ownerConsentRecord{},
	})
	return v.(*ownerConsentQueue)
}

// RegisterOwnerConsentAct lets the owner be asked for requests to the route
// pattern names, "METHOD /full/chi/{pattern}" as the gate keys routes. Call it
// once per server, from an add-on's Prepare: a route mounted again on every
// router build would register twice, which is refused.
//
// Refused: a route closed to a controller at any score (controllerOwnerOnly,
// the core's and every add-on's), because what those do (the keys, the owners,
// recovery) is not done by one signature over a request somebody else
// prepared; an act missing its wording or its state; one registered twice; and
// a route this Identity Agent's router does not serve, where the router is
// built already (otherwise the request is matched against the router when the
// owner is asked, and an act for a route nobody serves is never asked).
func (s *CoreServer) RegisterOwnerConsentAct(pattern string, act OwnerConsentAct) error {
	method, path, ok := strings.Cut(pattern, " ")
	if !ok || !isConsentableMethod(method) || !strings.HasPrefix(path, "/api/") || strings.ContainsAny(path, " ?#") {
		return fmt.Errorf("%q is not a route: give \"METHOD /api/path/{param}\" as the gate keys it", pattern)
	}
	if act.Wording == nil || act.StateOf == nil {
		return fmt.Errorf("%s: an act needs its wording and its state, so the owner reads what it does and a changed state stops it", pattern)
	}
	if why, closed := everyControllerOwnerOnly()[pattern]; closed {
		return fmt.Errorf("%s is for the owner's own keys alone (%s), and is not done on a consent to a request somebody else prepared", pattern, why)
	}
	if s.router != nil && !routeIsServed(s.router, method, path) {
		return fmt.Errorf("%s is not a route this Identity Agent serves", pattern)
	}
	q := s.ownerConsents()
	q.mu.Lock()
	defer q.mu.Unlock()
	if _, twice := q.acts[pattern]; twice {
		return fmt.Errorf("%s is registered already", pattern)
	}
	q.acts[pattern] = act
	return nil
}

// isConsentableMethod is a method an owner's device will show and sign.
func isConsentableMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// routeIsServed says whether routes serves method on exactly pattern.
func routeIsServed(routes chi.Routes, method, pattern string) bool {
	found := false
	_ = chi.Walk(routes, func(m, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if m == method && strings.TrimSuffix(route, "/") == strings.TrimSuffix(pattern, "/") {
			found = true
		}
		return nil
	})
	return found
}

// actFor is the act registered for pattern.
func (s *CoreServer) actFor(pattern string) (OwnerConsentAct, bool) {
	q := s.ownerConsents()
	q.mu.Lock()
	defer q.mu.Unlock()
	a, ok := q.acts[pattern]
	return a, ok
}

func (s *CoreServer) ownerConsentsPath() string { return filepath.Join(s.DataDir, ownerConsentsFile) }

// loadLocked reads the Asks kept on disk, once per process. An Ask found
// executing was running when the process stopped: whether its request was
// carried out cannot be told from here, so it is closed as unknown and never
// run again. Called with q.mu held.
func (s *CoreServer) loadOwnerConsentsLocked(q *ownerConsentQueue) error {
	if q.loaded {
		return nil
	}
	var kept []*ownerConsentRecord
	if _, err := readKeptRecord(s.ownerConsentsPath(), "the requests waiting for the owner's approval",
		"no request can be sent to the owner for approval", errRecordUnreadable, &kept); err != nil {
		return err
	}
	now := time.Now().UTC()
	changed := false
	for _, rec := range kept {
		if rec == nil || rec.ID == "" {
			continue
		}
		if rec.State == ownerConsentExecuting {
			rec.State, rec.Outcome, rec.Closed = ownerConsentClosed, outcomeUnknown, now
			rec.Reason = "this may or may not have been carried out: this Identity Agent stopped while it was running"
			changed = true
		}
		q.records[rec.ID] = rec
	}
	q.loaded = true
	if s.pruneOwnerConsentsLocked(q, now) || changed {
		return s.saveOwnerConsentsLocked(q)
	}
	return nil
}

// pruneOwnerConsentsLocked forgets Asks that ended more than
// ownerConsentKeptFor ago, and says whether it forgot any.
func (s *CoreServer) pruneOwnerConsentsLocked(q *ownerConsentQueue, now time.Time) bool {
	pruned := false
	for id, rec := range q.records {
		ended := rec.Closed
		if rec.State == ownerConsentPending {
			ended = rec.Expires
		}
		if rec.State != ownerConsentExecuting && !ended.IsZero() && now.Sub(ended) > ownerConsentKeptFor {
			delete(q.records, id)
			pruned = true
		}
	}
	return pruned
}

// makeRoomLocked forgets Asks that ended (closed, expired or void, never one
// open or running) until fewer than maxOwnerConsentsKept are kept, and says
// whether there is room. Whoever asked for a forgotten Ask can no longer read
// how it ended, so what it forgets is chosen so no asker can erase another's
// outcomes, or hold the whole store:
//  1. the new Ask's asker's own ended Asks, oldest first;
//  2. then the oldest ended Ask of whichever asker keeps more than
//     maxOwnerConsentsKeptPerAsker, the asker keeping the most first, so one
//     controller's history cannot keep every other controller from asking;
//  3. then other askers' Asks that ended more than ownerConsentKeptAtLeast
//     ago, oldest first.
//
// Only Asks still open, and outcomes of askers within their share still
// fresh, can leave no room.
//
// What has ended is read under one key state, read once. If it cannot be
// read, nothing is forgotten and the error is returned: an Ask still open
// must never read as void, and be forgotten, because of a failed read.
func (s *CoreServer) makeRoomLocked(q *ownerConsentQueue, now time.Time, asker ownerConsentAskedBy) (bool, error) {
	if len(q.records) < maxOwnerConsentsKept {
		return true, nil
	}
	keyState, err := readOwnKeyState(s)
	if err != nil {
		return false, err
	}
	type ended struct {
		id string
		at time.Time
	}
	kept := map[ownerConsentAskedBy]int{}
	endedBy := map[ownerConsentAskedBy][]ended{}
	whose := func(rec *ownerConsentRecord) ownerConsentAskedBy {
		return ownerConsentAskedBy{Kind: rec.AskedBy.Kind, AID: rec.AskedBy.AID}
	}
	for id, rec := range q.records {
		kept[whose(rec)]++
		if st, _ := outcomeUnder(rec, now, keyState); st != ownerConsentClosed {
			continue
		}
		at := rec.Closed
		if at.IsZero() {
			at = rec.Expires
			if !now.After(at) {
				at = rec.Created // void: it ended when the keys moved, some time after it was made
			}
		}
		endedBy[whose(rec)] = append(endedBy[whose(rec)], ended{id, at})
	}
	for k := range endedBy {
		sort.Slice(endedBy[k], func(i, j int) bool { return endedBy[k][i].at.Before(endedBy[k][j].at) })
	}
	full := func() bool { return len(q.records) >= maxOwnerConsentsKept }
	forgetOldest := func(of ownerConsentAskedBy) {
		e := endedBy[of][0]
		endedBy[of] = endedBy[of][1:]
		delete(q.records, e.id)
		kept[of]--
	}

	// 1. The asker's own.
	ours := ownerConsentAskedBy{Kind: asker.Kind, AID: asker.AID}
	for full() && len(endedBy[ours]) > 0 {
		forgetOldest(ours)
	}
	// 2. Whoever keeps more than its share, the most first.
	for full() {
		most, mostKept := ownerConsentAskedBy{}, maxOwnerConsentsKeptPerAsker
		for k, n := range kept {
			if n > mostKept && len(endedBy[k]) > 0 {
				most, mostKept = k, n
			}
		}
		if mostKept == maxOwnerConsentsKeptPerAsker {
			break
		}
		forgetOldest(most)
	}
	// 3. Others' that ended more than a day ago.
	var aged []ended
	for _, es := range endedBy {
		for _, e := range es {
			if now.Sub(e.at) >= ownerConsentKeptAtLeast {
				aged = append(aged, e)
			}
		}
	}
	sort.Slice(aged, func(i, j int) bool { return aged[i].at.Before(aged[j].at) })
	for _, e := range aged {
		if !full() {
			break
		}
		delete(q.records, e.id)
	}
	return !full(), nil
}

// readOwnKeyState is ownKeyState, read where Asks are forgotten. A variable so
// a test can make the read fail.
var readOwnKeyState = (*CoreServer).ownKeyState

// saveOwnerConsentsLocked writes every Ask, whole, in place of the file.
func (s *CoreServer) saveOwnerConsentsLocked(q *ownerConsentQueue) error {
	all := make([]*ownerConsentRecord, 0, len(q.records))
	for _, rec := range q.records {
		all = append(all, rec)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Created.Before(all[j].Created) })
	out, err := json.Marshal(all)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.DataDir, 0o700); err != nil {
		return err
	}
	return atomicfile.Write(s.ownerConsentsPath(), out, 0o600)
}

// withOwnerConsents runs fn on the loaded queue, under its lock.
func (s *CoreServer) withOwnerConsents(fn func(q *ownerConsentQueue) error) error {
	q := s.ownerConsents()
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := s.loadOwnerConsentsLocked(q); err != nil {
		return err
	}
	return fn(q)
}

// ownKeyState is the SAID of this Identity Agent's newest establishment event
// in its own key log: the key state an Ask is made under. A later one (the
// organisation's keys or owners changed) voids the Ask.
func (s *CoreServer) ownKeyState() (string, error) {
	agent := s.thisIdentityAgentsIdentifier()
	if agent == "" {
		return "", errors.New("this Identity Agent has no identity yet")
	}
	events, err := s.DataStore.GetEvents(agent)
	if err != nil {
		return "", err
	}
	sn, err := latestEstablishmentSN(events)
	if err != nil {
		return "", err
	}
	for _, e := range events {
		switch e.EventType {
		case "icp", "rot", "dip", "drt":
			if e.SequenceNumber == sn {
				if said := saidOfEventRecord(e); said != "" {
					return said, nil
				}
			}
		}
	}
	return "", errors.New("this Identity Agent's newest key event names no digest")
}

// effectiveOutcome is how rec stands when read: a pending Ask past its expiry
// is expired, and one made under a key state that is no longer this Identity
// Agent's newest is void. Neither is stored: each is a fact read at the time.
func (s *CoreServer) effectiveOutcome(rec *ownerConsentRecord, now time.Time) (state, outcome string) {
	if rec.State != ownerConsentPending || now.After(rec.Expires) {
		return outcomeUnder(rec, now, "")
	}
	ks, err := s.ownKeyState()
	if err != nil {
		return ownerConsentClosed, outcomeVoid
	}
	return outcomeUnder(rec, now, ks)
}

// outcomeUnder is effectiveOutcome with this Identity Agent's key state
// already read, for a pass over many Asks.
func outcomeUnder(rec *ownerConsentRecord, now time.Time, keyState string) (state, outcome string) {
	if rec.State != ownerConsentPending {
		return rec.State, rec.Outcome
	}
	if now.After(rec.Expires) {
		return ownerConsentClosed, outcomeExpired
	}
	if keyState != rec.KeyState {
		return ownerConsentClosed, outcomeVoid
	}
	return ownerConsentPending, ""
}

// checkShown says why lines cannot be shown to the owner as they are.
func checkShown(lines []string) error {
	if len(lines) == 0 || len(lines) > maxOwnerConsentLines {
		return fmt.Errorf("an act shows the owner 1 to %d lines, and this one gave %d", maxOwnerConsentLines, len(lines))
	}
	for _, l := range lines {
		if strings.TrimSpace(l) == "" || len([]rune(l)) > maxOwnerConsentLineLen {
			return fmt.Errorf("an act's line is empty or longer than %d characters", maxOwnerConsentLineLen)
		}
		if hidesOrMovesText(l) {
			return errors.New("an act's line holds a character that is not shown as itself (a control, format or line-breaking character)")
		}
	}
	return nil
}

// hidesOrMovesText is whether s holds a character that is not shown as
// itself (notShownAsItself). Both sides hold text to this one rule: this
// organisation before it asks, and the owner's device before it shows.
func hidesOrMovesText(s string) bool {
	rs := []rune(s)
	for i := range rs {
		if notShownAsItself(rs, i) {
			return true
		}
	}
	return false
}

// notShownAsItself is whether rs[i] is a character that is not shown as
// itself and can change what the words around it seem to say: a control
// character (Cc); a format character (Cf), which is drawn as nothing or
// reorders the text around it (the zero-width characters, the byte order
// mark, the bidirectional marks and overrides); or a line or paragraph
// separator (Zl, Zp), drawn as a line break.
//
// The one exception is a joiner where it changes how a word is drawn, which
// is ordinary writing in several living scripts (joinerShapesTheWord). Its
// neighbours decide that, so this reads rs[i] in its place in rs.
func notShownAsItself(rs []rune, i int) bool {
	c := rs[i]
	if c == zeroWidthNonJoiner || c == zeroWidthJoiner {
		return !joinerShapesTheWord(rs, i)
	}
	return unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp)
}

const (
	zeroWidthNonJoiner = '\u200c'
	zeroWidthJoiner    = '\u200d'
)

// joinerShapesTheWord is whether the joiner at rs[i] changes how the word it
// sits in is drawn, in the contexts RFC 5892 (Appendix A.1, A.2) allows one
// in, and the emoji sequences Unicode defines (UTS #51). The tables are in
// the_joiner_tables.go, generated from the Unicode data files it names.
//   - Either joiner straight after a virama and before a letter: it chooses
//     the form of a conjunct, as in the Sinhala "Sri" (ශ්‍රී). And a joiner
//     between the Bengali ra and a virama, the spelling of ra with ya-phala
//     and no reph.
//   - A non-joiner after a letter that joins on its left (Joining_Type L or
//     D) and before one that joins on its right (R or D), marks that are
//     transparent to joining (T) between them aside: it keeps two letters
//     apart that would join, as in Persian (می‌خواهم). After a letter that
//     never joins on its left (alef, in "دا‌ود") it changes nothing.
//   - A joiner between two emoji that a listed emoji sequence joins, a
//     variation selector or skin tone after the first aside: it makes one
//     picture of them (👩‍💻). Between two that no sequence joins ("😀‍😀")
//     it changes nothing.
//
// Anywhere else it draws as nothing, so "ket‍tle" is not shown as "kettle".
func joinerShapesTheWord(rs []rune, i int) bool {
	if i == 0 || i == len(rs)-1 {
		return false
	}
	if unicode.Is(viramas, rs[i-1]) && unicode.IsLetter(rs[i+1]) {
		return true
	}
	// Bengali ra, joiner, virama: ra with ya-phala and no reph, as the
	// Unicode Standard's Bengali section spells it (র‍্যাব).
	if rs[i] == zeroWidthJoiner && rs[i-1] == bengaliRa && rs[i+1] == bengaliVirama {
		return true
	}
	switch rs[i] {
	case zeroWidthNonJoiner:
		b := i - 1
		for b > 0 && unicode.Is(transparentToJoining, rs[b]) {
			b--
		}
		a := i + 1
		for a < len(rs)-1 && unicode.Is(transparentToJoining, rs[a]) {
			a++
		}
		return unicode.Is(joinsOnTheLeft, rs[b]) && unicode.Is(joinsOnTheRight, rs[a])
	default:
		b := i - 1
		for b > 0 && (rs[b] == variationSelectorEmoji || isEmojiModifier(rs[b])) {
			b--
		}
		return emojiJoinedPairs[[2]rune{rs[b], rs[i+1]}]
	}
}

const (
	bengaliRa     = '\u09b0'
	bengaliVirama = '\u09cd'
)

// variationSelectorEmoji asks for the character before it to be drawn as an
// emoji (VS16).
const variationSelectorEmoji = '\ufe0f'

// isEmojiModifier is one of the five skin tones (U+1F3FB to U+1F3FF).
func isEmojiModifier(c rune) bool {
	return c >= 0x1F3FB && c <= 0x1F3FF
}

// labelForTheOwner is a controller's label as the owner gave it, on one line,
// at most maxOwnerConsentLabelLen characters.
func labelForTheOwner(label string) string {
	label = oneLineOf(label)
	if r := []rune(label); len(r) > maxOwnerConsentLabelLen {
		label = cutBefore(r, maxOwnerConsentLabelLen-1) + "…"
	}
	return label
}

// ownerConsentAskIn is what the owner or a controller sends to have the owner
// asked: the request exactly as it would have sent it.
type ownerConsentAskIn struct {
	Method  string `json:"method"`
	Path    string `json:"path"`
	BodyB64 string `json:"body_b64"`
}

// ownerConsentView is how an Ask stands, as the owner and controllers read it.
type ownerConsentView struct {
	ID           string   `json:"id"`
	State        string   `json:"state"`
	Outcome      string   `json:"outcome,omitempty"`
	Reason       string   `json:"reason,omitempty"`
	ResultStatus int      `json:"result_status,omitempty"`
	Act          string   `json:"act"`
	Shown        []string `json:"shown"`
	Expires      string   `json:"expires"`
	Pointer      string   `json:"pointer"`
}

// viewOf is rec as it is read now.
func (s *CoreServer) viewOf(rec *ownerConsentRecord, now time.Time) ownerConsentView {
	state, outcome := s.effectiveOutcome(rec, now)
	v := ownerConsentView{ID: rec.ID, State: state, Outcome: outcome, Reason: rec.Reason, ResultStatus: rec.ResultStatus,
		Act: rec.Act, Expires: rec.Expires.UTC().Format(time.RFC3339)}
	var ask ownerConsentAsk
	if json.Unmarshal(rec.Ask, &ask) == nil {
		v.Shown = ask.Params.Shown
		if base, ok := strings.CutSuffix(ask.AgentOOBI, "/public/oobi/"+ask.Agent); ok {
			v.Pointer = base + "/i/" + rec.Token
		}
	}
	if rec.State == ownerConsentPending {
		switch outcome {
		case outcomeExpired:
			v.Reason = "the owner did not answer in time"
		case outcomeVoid:
			v.Reason = "this organisation's keys or owners changed after the owner was asked; ask again"
		}
	}
	return v
}

// handleAskTheOwner is POST /api/owner-consents: the owner, or a controller the
// owner authorised, has the owner asked for one exact request to a route with
// a registered act. Never an AI agent's token.
func (s *CoreServer) handleAskTheOwner(w http.ResponseWriter, r *http.Request) {
	if !s.isOwnerOrItsController(r) {
		denyAuthorization(w, "only the owner, or a controller the owner authorised, may ask the owner to approve a request")
		return
	}
	raw, err := boundedread.All(r.Body, boundedread.Document)
	if err != nil {
		http.Error(w, "the request is too large or unreadable", boundedread.Status(err))
		return
	}
	var in ownerConsentAskIn
	if err := json.Unmarshal(raw, &in); err != nil {
		jsonError(w, "send {method, path, body_b64}", http.StatusBadRequest)
		return
	}
	body, err := base64.StdEncoding.DecodeString(in.BodyB64)
	if err != nil {
		jsonError(w, "body_b64 is not base64", http.StatusBadRequest)
		return
	}
	method := strings.ToUpper(in.Method)
	// The path exactly as it is routed: nothing escaped, nothing that a
	// later reading could take for another path than the one matched here.
	if !isConsentableMethod(method) || !strings.HasPrefix(in.Path, "/api/") || strings.ContainsAny(in.Path, "?#% \\") ||
		strings.Contains(in.Path, "//") || strings.Contains(in.Path, "/../") || strings.HasSuffix(in.Path, "/..") ||
		strings.Contains(in.Path, "/./") || hidesOrMovesText(in.Path) {
		jsonError(w, "send the method and the path of a request under /api/, unescaped, with no query", http.StatusBadRequest)
		return
	}
	if s.router == nil {
		jsonError(w, "this Identity Agent is not serving requests yet", http.StatusServiceUnavailable)
		return
	}
	// Matched as it will be run, so the act's wording and state read the
	// {params} the handler will be given.
	probe, probeErr := consentRequestAsRun(method, in.Path, nil)
	pattern, params := "", map[string]string(nil)
	if probeErr == nil {
		pattern, params = matchedRoute(s.router, probe)
	}
	act, ok := s.actFor(method + " " + pattern)
	if pattern == "" || !ok {
		jsonError(w, "the owner cannot be asked to approve this request: it is not one this Identity Agent offers for the owner's approval", http.StatusBadRequest)
		return
	}
	actName := method + " " + pattern

	// Exactly one owner, the one the key log names, with a key this Identity
	// Agent can check the answer against.
	agent := s.thisIdentityAgentsIdentifier()
	if agent == "" {
		jsonError(w, "this Identity Agent has no identity yet", http.StatusConflict)
		return
	}
	if owners, err := s.ownersOfOwnIdentity(agent); err == nil && len(owners) > 1 {
		jsonError(w, manyOwnersRefusal, http.StatusConflict)
		return
	}
	owner, ok := s.theOwner()
	if !ok {
		jsonError(w, "this Identity Agent has no owner to ask", http.StatusConflict)
		return
	}
	if _, ok := s.namedOwnersKey(owner); !ok {
		jsonError(w, "the owner's key cannot be checked here, so the owner's answer could not be", http.StatusConflict)
		return
	}

	// Who asked, as the owner gave it: a controller by the label the owner
	// gave it when authorising it, never by anything it says of itself.
	askedBy := ownerConsentAskedBy{Kind: "owner"}
	if g, ok := TheControllerThatAsked(r); ok {
		askedBy = ownerConsentAskedBy{Kind: "controller", AID: g.ControllerAID, Label: labelForTheOwner(g.Label)}
	}

	frozen := FrozenRequest{Method: method, Path: in.Path, Body: body, Params: params}
	shown, err := act.Wording(frozen)
	if err != nil {
		jsonError(w, "the owner cannot be asked for this: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := checkShown(shown); err != nil {
		jsonError(w, "the owner cannot be shown this request: "+err.Error(), http.StatusInternalServerError)
		return
	}
	state, noneBecause, err := act.StateOf(frozen)
	if err != nil {
		jsonError(w, "the owner cannot be asked for this: "+err.Error(), http.StatusBadRequest)
		return
	}
	var pre ownerConsentPrecondition
	switch {
	case state != "":
		pre.State = state
	case strings.TrimSpace(noneBecause) != "":
		pre.None = noneBecause
	default:
		jsonError(w, "the act gave neither the state it changes nor why it needs none", http.StatusInternalServerError)
		return
	}
	keyState, err := s.ownKeyState()
	if err != nil {
		jsonError(w, "this Identity Agent's key state cannot be read: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	publicURL := s.whereAnOwnersDeviceAnswers(r)
	if publicURL == "" {
		jsonError(w, "this Identity Agent has no public address for the owner's device to answer at", http.StatusConflict)
		return
	}

	nonceB, sessB := make([]byte, 32), make([]byte, 16)
	for _, b := range [][]byte{nonceB, sessB} {
		if _, err := rand.Read(b); err != nil {
			jsonError(w, "no randomness", http.StatusInternalServerError)
			return
		}
	}
	now := time.Now().UTC()
	expires := now.Add(ownerConsentLife)
	bodyDigest := iacrypto.Blake3QB64Must(body)
	agentOOBI := fmt.Sprintf("%s/public/oobi/%s", publicURL, agent)
	token := hex.EncodeToString(sessB)
	ask := ownerConsentAsk{
		V: "ASK1", T: ActionOwnerConsent, Agent: agent, AgentOOBI: agentOOBI, SignerOOBI: agentOOBI,
		Nonce: base64.RawURLEncoding.EncodeToString(nonceB), Dt: now.Format(time.RFC3339), Expiry: expires.Format(time.RFC3339),
		SessionToken: token, To: []string{owner},
		Params: ownerConsentParams{
			Act:          actName,
			Request:      ownerConsentRequest{Method: method, Path: in.Path, BodyB64: in.BodyB64, BodyDigest: bodyDigest},
			Precondition: pre, Shown: shown, AskedBy: askedBy, KeyState: keyState,
		},
	}
	// Signed with this Identity Agent's own key in force, the key its log at
	// agent_oobi names, so the owner's device knows the Ask is this Identity
	// Agent's and not a copy re-signed by whoever served it.
	signedAsk, err := s.signOwnerConsentAsk(ask)
	if err != nil {
		jsonError(w, "this Identity Agent cannot sign the request: "+err.Error(), statusForUnreadable(err, http.StatusServiceUnavailable))
		return
	}
	rec := &ownerConsentRecord{
		ID: askDigest(signedAsk), Token: token, Ask: signedAsk, Act: actName, Method: method, Path: in.Path, Body: body,
		BodyDigest: bodyDigest, Precondition: pre, KeyState: keyState, Owner: owner, AskedBy: askedBy, Nonce: ask.Nonce,
		State: ownerConsentPending, Created: now, Expires: expires,
	}
	status, refusal := http.StatusCreated, ""
	// theirsAlready is the Ask this asker already has open for exactly this
	// request, given back with the refusal so its screen can show the code
	// again or withdraw it. Never another asker's: it would learn of an Ask
	// that is not its own.
	var theirsAlready *ownerConsentView
	// stale is this asker's own open Ask for exactly this request, whose lines
	// or the state it was asked against are no longer what asking now gives:
	// it could never be approved, and would show the owner what is no longer
	// true. It is closed as withdrawn, replaced by the new Ask.
	var stale *ownerConsentRecord
	err = s.withOwnerConsents(func(q *ownerConsentQueue) error {
		s.pruneOwnerConsentsLocked(q, now)
		waiting := 0
		for _, other := range q.records {
			st, _ := outcomeUnder(other, now, keyState)
			if st != ownerConsentPending && st != ownerConsentExecuting {
				continue
			}
			if other.Method == method && other.Path == in.Path && other.BodyDigest == bodyDigest {
				theirs := other.AskedBy.Kind == askedBy.Kind && other.AskedBy.AID == askedBy.AID
				if theirs && st == ownerConsentPending &&
					(other.Precondition != pre || !slices.Equal(s.viewOf(other, now).Shown, shown)) {
					stale = other
					continue
				}
				status, refusal = http.StatusConflict, "the owner is already being asked for exactly this request"
				if theirs {
					v := s.viewOf(other, now)
					theirsAlready = &v
				}
				return nil
			}
			if other.AskedBy.AID == askedBy.AID && other.AskedBy.Kind == askedBy.Kind {
				waiting++
			}
		}
		if waiting >= maxPendingOwnerConsentsPerAsker {
			status, refusal = http.StatusTooManyRequests,
				fmt.Sprintf("%d requests from here are already waiting for the owner; wait for one to be answered or withdraw one", waiting)
			return nil
		}
		room, err := s.makeRoomLocked(q, now, askedBy)
		if err != nil {
			status, refusal = http.StatusServiceUnavailable, "this Identity Agent's key state cannot be read, so nothing kept is forgotten to make room; try again"
			return nil
		}
		if !room && askedBy.Kind != "owner" {
			status, refusal = http.StatusServiceUnavailable, "too many requests are waiting for the owner"
			return nil
		}
		var staleBefore ownerConsentRecord
		if stale != nil {
			staleBefore = *stale
			stale.State, stale.Outcome, stale.Closed = ownerConsentClosed, outcomeWithdrawn, now
			stale.Reason = "replaced by a new request: what it changes, or what the owner is shown, moved since it was asked"
		}
		q.records[rec.ID] = rec
		if err := s.saveOwnerConsentsLocked(q); err != nil {
			// Fail closed: an Ask the agent cannot keep is one a restart
			// forgets, with whatever became of it.
			delete(q.records, rec.ID)
			if stale != nil {
				*stale = staleBefore
			}
			return err
		}
		return nil
	})
	if err != nil {
		log.Printf("[owner-consent] could not keep a request for the owner: %v", err)
		jsonError(w, "the request for the owner could not be kept", statusForUnreadable(err, http.StatusInternalServerError))
		return
	}
	if theirsAlready != nil {
		jsonreply.Write(w, status, map[string]interface{}{
			"error": refusal, "id": theirsAlready.ID, "pointer": theirsAlready.Pointer, "expires": theirsAlready.Expires,
			"shown": theirsAlready.Shown, "state": theirsAlready.State,
		})
		return
	}
	if refusal != "" {
		jsonError(w, refusal, status)
		return
	}
	jsonreply.Write(w, http.StatusCreated, map[string]interface{}{
		"id": rec.ID, "pointer": publicURL + "/i/" + token, "expires": expires.Format(time.RFC3339),
		"shown": shown, "state": ownerConsentPending,
	})
}

// signOwnerConsentAsk is ask's exact bytes, signed with this Identity
// Agent's own key in force (signAsk).
func (s *CoreServer) signOwnerConsentAsk(ask ownerConsentAsk) ([]byte, error) {
	seed, err := s.identitySigningSeed()
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	unsigned, err := json.Marshal(ask)
	if err != nil {
		return nil, err
	}
	return signAsk(unsigned, seed)
}

// ownerConsentAskBytes is the Ask of action 10 served at /i/{token}, exactly
// as it was signed, while it waits for the owner.
func (s *CoreServer) ownerConsentAskBytes(token string) ([]byte, bool) {
	if token == "" {
		return nil, false
	}
	var out []byte
	_ = s.withOwnerConsents(func(q *ownerConsentQueue) error {
		for _, rec := range q.records {
			if rec.Token == token && rec.State == ownerConsentPending {
				out = rec.Ask
			}
		}
		return nil
	})
	return out, out != nil
}

// handleOwnerConsentStatus is GET /api/owner-consents/{id}: how an Ask stands,
// for the owner or a controller the owner authorised.
func (s *CoreServer) handleOwnerConsentStatus(w http.ResponseWriter, r *http.Request) {
	if !s.isOwnerOrItsController(r) {
		denyAuthorization(w, "only the owner, or a controller the owner authorised, may read a request to the owner")
		return
	}
	id := chi.URLParam(r, "id")
	var view *ownerConsentView
	err := s.withOwnerConsents(func(q *ownerConsentQueue) error {
		if rec, ok := q.records[id]; ok {
			v := s.viewOf(rec, time.Now().UTC())
			view = &v
		}
		return nil
	})
	if err != nil {
		jsonError(w, "the requests to the owner cannot be read", statusForUnreadable(err, http.StatusInternalServerError))
		return
	}
	if view == nil {
		jsonError(w, "no such request to the owner", http.StatusNotFound)
		return
	}
	jsonreply.Write(w, http.StatusOK, view)
}

// handleWithdrawOwnerConsent is POST /api/owner-consents/{id}/withdraw: the
// owner, or the controller that asked, ends an Ask still waiting.
func (s *CoreServer) handleWithdrawOwnerConsent(w http.ResponseWriter, r *http.Request) {
	g, isController := TheControllerThatAsked(r)
	isOwner := !isController && theGateAdmittedTheOwner(r)
	if !isController && !isOwner {
		denyAuthorization(w, "only the owner, or the controller that asked, may withdraw a request to the owner")
		return
	}
	s.closeOwnerConsent(w, r, outcomeWithdrawn, func(rec *ownerConsentRecord) (string, bool) {
		if isOwner {
			return "withdrawn by the owner", true
		}
		if rec.AskedBy.Kind != "controller" || rec.AskedBy.AID != g.ControllerAID {
			return "", false
		}
		if rec.AskedBy.Label != "" {
			return "withdrawn by " + QuotedLabel(rec.AskedBy.Label), true
		}
		return "withdrawn by the controller that asked", true
	})
}

// handleDeclineOwnerConsent is POST /api/owner-consents/{id}/decline: the
// owner, by an ordinary owner request (IA-REQ-V2, checked at the gate), says
// no. Never a controller.
func (s *CoreServer) handleDeclineOwnerConsent(w http.ResponseWriter, r *http.Request) {
	if _, isController := TheControllerThatAsked(r); isController || !theGateAdmittedTheOwner(r) {
		denyAuthorization(w, "only the owner may decline a request to the owner")
		return
	}
	s.closeOwnerConsent(w, r, outcomeDeclined, func(*ownerConsentRecord) (string, bool) {
		return "declined by the owner", true
	})
}

// closeOwnerConsent closes the Ask {id} names with outcome, where it is still
// waiting and may says the caller may.
func (s *CoreServer) closeOwnerConsent(w http.ResponseWriter, r *http.Request, outcome string, may func(*ownerConsentRecord) (string, bool)) {
	id := chi.URLParam(r, "id")
	status, refusal := http.StatusOK, ""
	var view ownerConsentView
	err := s.withOwnerConsents(func(q *ownerConsentQueue) error {
		rec, ok := q.records[id]
		if !ok {
			status, refusal = http.StatusNotFound, "no such request to the owner"
			return nil
		}
		reason, allowed := may(rec)
		if !allowed {
			status, refusal = http.StatusForbidden, "only the owner, or the controller that asked, may withdraw a request to the owner"
			return nil
		}
		now := time.Now().UTC()
		if st, _ := s.effectiveOutcome(rec, now); st != ownerConsentPending {
			status, refusal = http.StatusConflict, "this request is no longer waiting for the owner"
			return nil
		}
		before := *rec
		rec.State, rec.Outcome, rec.Reason, rec.Closed = ownerConsentClosed, outcome, reason, now
		if err := s.saveOwnerConsentsLocked(q); err != nil {
			*rec = before
			return err
		}
		view = s.viewOf(rec, now)
		return nil
	})
	if err != nil {
		jsonError(w, "the request to the owner could not be closed", statusForUnreadable(err, http.StatusInternalServerError))
		return
	}
	if refusal != "" {
		jsonError(w, refusal, status)
		return
	}
	jsonreply.Write(w, http.StatusOK, view)
}

// TheOwnerConsentedTo says whether r is running on the owner's consent, and
// gives the Ask's identifier, for a handler that records who authorised what.
func TheOwnerConsentedTo(r *http.Request) (askDigest string, ok bool) {
	p, ok := ownerConsentProofOf(r)
	if !ok {
		return "", false
	}
	return p.AskDigest, true
}

// mountOwnerConsentRoutes mounts the owner consent routes. Every one but the
// callback is the owner's or a controller's (the gate's default); the callback
// is open, and checks what it is sent (owner_consent_callback.go).
func (s *CoreServer) mountOwnerConsentRoutes(r chi.Router) {
	r.Post("/api/owner-consents", s.handleAskTheOwner)
	r.Post("/api/owner-consents/callback", s.handleOwnerConsentCallback)
	r.Get("/api/owner-consents/{id}", s.handleOwnerConsentStatus)
	r.Post("/api/owner-consents/{id}/withdraw", s.handleWithdrawOwnerConsent)
	r.Post("/api/owner-consents/{id}/decline", s.handleDeclineOwnerConsent)
}
