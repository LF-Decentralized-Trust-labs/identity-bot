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
	"identity-agent-core/login"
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
// first, then others' that ended more than ownerConsentKeptAtLeast ago. Only
// Asks still open, and others' outcomes still fresh, can leave none, and the
// owner's own asking is never refused for it (makeRoomLocked).
const maxOwnerConsentsKept = 256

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
// how it ended, so what it forgets is chosen so one asker cannot erase
// another's outcomes: the new Ask's asker's own ended Asks go first, oldest
// first; then other askers' Asks that ended more than ownerConsentKeptAtLeast
// ago, oldest first. Only Asks still open, and others' outcomes still fresh,
// can leave no room; each asker has at most maxPendingOwnerConsentsPerAsker
// open, so one controller asking and withdrawing pushes out only its own
// history.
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
		id   string
		at   time.Time
		ours bool
	}
	var gone []ended
	for id, rec := range q.records {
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
		ours := rec.AskedBy.Kind == asker.Kind && rec.AskedBy.AID == asker.AID
		if ours || now.Sub(at) >= ownerConsentKeptAtLeast {
			gone = append(gone, ended{id, at, ours})
		}
	}
	sort.Slice(gone, func(i, j int) bool {
		if gone[i].ours != gone[j].ours {
			return gone[i].ours
		}
		return gone[i].at.Before(gone[j].at)
	})
	for _, e := range gone {
		if len(q.records) < maxOwnerConsentsKept {
			break
		}
		delete(q.records, e.id)
	}
	return len(q.records) < maxOwnerConsentsKept, nil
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

// ownerConsentPublicURL is where the owner's device reaches this Identity
// Agent, found as action 9 finds it.
func (s *CoreServer) ownerConsentPublicURL(r *http.Request) string {
	publicURL := ""
	if s.EndpointService != nil {
		publicURL = s.EndpointService.CurrentURL()
	}
	if publicURL == "" {
		publicURL = s.getPublicURL(r)
	}
	return strings.TrimRight(publicURL, "/")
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
// sits in is drawn, after the contexts RFC 5892 (Appendix A.1, A.2) allows
// one in, and the emoji sequences Unicode defines (UTS #51):
//   - either joiner straight after a virama and before a letter: it chooses
//     the form of a conjunct, as in the Sinhala "Sri" (ශ්‍රී);
//   - a non-joiner between two letters of a script whose letters join (Arabic,
//     Syriac, N'Ko, Mongolian and the like), marks between them aside: it
//     keeps them apart, as in Persian (می‌خواهم);
//   - a joiner between two emoji, a variation selector or skin tone after
//     the first aside: it makes one picture of them (👩‍💻).
//
// Anywhere else it draws as nothing, so "ket‍tle" is not shown as "kettle".
func joinerShapesTheWord(rs []rune, i int) bool {
	if i == 0 || i == len(rs)-1 {
		return false
	}
	before, after := rs[i-1], rs[i+1]
	if unicode.Is(viramas, before) && unicode.IsLetter(after) {
		return true
	}
	// The letters either side, past any marks (vowel signs, a variation
	// selector) between them and the joiner.
	b := i - 1
	for b > 0 && unicode.Is(unicode.Mn, rs[b]) {
		b--
	}
	a := i + 1
	for a < len(rs)-1 && unicode.Is(unicode.Mn, rs[a]) {
		a++
	}
	switch rs[i] {
	case zeroWidthNonJoiner:
		return unicode.IsLetter(rs[b]) && unicode.IsLetter(rs[a]) &&
			unicode.In(rs[b], joiningScripts...) && unicode.In(rs[a], joiningScripts...)
	default:
		if isEmojiModifier(rs[b]) && b > 0 {
			b--
		}
		return isEmoji(rs[b]) && isEmoji(after)
	}
}

// joiningScripts are the scripts whose letters join their neighbours, where a
// non-joiner between two letters keeps them apart.
var joiningScripts = []*unicode.RangeTable{
	unicode.Arabic, unicode.Syriac, unicode.Nko, unicode.Mongolian, unicode.Mandaic, unicode.Manichaean,
	unicode.Psalter_Pahlavi, unicode.Sogdian, unicode.Old_Uyghur, unicode.Adlam, unicode.Hanifi_Rohingya,
}

// isEmoji is a picture an emoji sequence is made of: a symbol (So) in the
// blocks every emoji a joiner joins comes from (the arrows to the
// miscellaneous symbols, U+2190 to U+2BFF, and the pictographs from U+1F000),
// or a skin tone.
func isEmoji(c rune) bool {
	return (unicode.Is(unicode.So, c) && (c >= 0x1F000 || c >= 0x2190 && c <= 0x2BFF)) || isEmojiModifier(c)
}

// isEmojiModifier is one of the five skin tones (U+1F3FB to U+1F3FF).
func isEmojiModifier(c rune) bool {
	return c >= 0x1F3FB && c <= 0x1F3FF
}

// viramas are the characters of canonical combining class 9 (Virama), as
// Unicode 16 lists them: a joiner straight after one shapes a conjunct.
var viramas = &unicode.RangeTable{
	R16: []unicode.Range16{
		{0x094D, 0x094D, 1}, {0x09CD, 0x09CD, 1}, {0x0A4D, 0x0A4D, 1}, {0x0ACD, 0x0ACD, 1},
		{0x0B4D, 0x0B4D, 1}, {0x0BCD, 0x0BCD, 1}, {0x0C4D, 0x0C4D, 1}, {0x0CCD, 0x0CCD, 1},
		{0x0D3B, 0x0D3B, 1}, {0x0D3C, 0x0D3C, 1}, {0x0D4D, 0x0D4D, 1}, {0x0DCA, 0x0DCA, 1},
		{0x0E3A, 0x0E3A, 1}, {0x0EBA, 0x0EBA, 1}, {0x0F84, 0x0F84, 1}, {0x1039, 0x1039, 1},
		{0x103A, 0x103A, 1}, {0x1714, 0x1714, 1}, {0x1715, 0x1715, 1}, {0x1734, 0x1734, 1},
		{0x17D2, 0x17D2, 1}, {0x1A60, 0x1A60, 1}, {0x1B44, 0x1B44, 1}, {0x1BAA, 0x1BAA, 1},
		{0x1BAB, 0x1BAB, 1}, {0x1BF2, 0x1BF2, 1}, {0x1BF3, 0x1BF3, 1}, {0x2D7F, 0x2D7F, 1},
		{0xA806, 0xA806, 1}, {0xA82C, 0xA82C, 1}, {0xA8C4, 0xA8C4, 1}, {0xA953, 0xA953, 1},
		{0xA9C0, 0xA9C0, 1}, {0xAAF6, 0xAAF6, 1}, {0xABED, 0xABED, 1},
	},
	R32: []unicode.Range32{
		{0x10A3F, 0x10A3F, 1}, {0x11046, 0x11046, 1}, {0x11070, 0x11070, 1}, {0x1107F, 0x1107F, 1},
		{0x110B9, 0x110B9, 1}, {0x11133, 0x11133, 1}, {0x11134, 0x11134, 1}, {0x111C0, 0x111C0, 1},
		{0x11235, 0x11235, 1}, {0x112EA, 0x112EA, 1}, {0x1134D, 0x1134D, 1}, {0x113CE, 0x113CE, 1},
		{0x113CF, 0x113CF, 1}, {0x113D0, 0x113D0, 1}, {0x11442, 0x11442, 1}, {0x114C2, 0x114C2, 1},
		{0x115BF, 0x115BF, 1}, {0x1163F, 0x1163F, 1}, {0x116B6, 0x116B6, 1}, {0x1172B, 0x1172B, 1},
		{0x11839, 0x11839, 1}, {0x1193D, 0x1193D, 1}, {0x1193E, 0x1193E, 1}, {0x119E0, 0x119E0, 1},
		{0x11A34, 0x11A34, 1}, {0x11A47, 0x11A47, 1}, {0x11A99, 0x11A99, 1}, {0x11C3F, 0x11C3F, 1},
		{0x11D44, 0x11D44, 1}, {0x11D45, 0x11D45, 1}, {0x11D97, 0x11D97, 1}, {0x11F41, 0x11F41, 1},
		{0x11F42, 0x11F42, 1}, {0x1612F, 0x1612F, 1},
	},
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
	publicURL := s.ownerConsentPublicURL(r)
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
	err = s.withOwnerConsents(func(q *ownerConsentQueue) error {
		s.pruneOwnerConsentsLocked(q, now)
		waiting := 0
		for _, other := range q.records {
			if st, _ := outcomeUnder(other, now, keyState); st != ownerConsentPending && st != ownerConsentExecuting {
				continue
			}
			if other.Method == method && other.Path == in.Path && other.BodyDigest == bodyDigest {
				status, refusal = http.StatusConflict, "the owner is already being asked for exactly this request"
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
		q.records[rec.ID] = rec
		if err := s.saveOwnerConsentsLocked(q); err != nil {
			// Fail closed: an Ask the agent cannot keep is one a restart
			// forgets, with whatever became of it.
			delete(q.records, rec.ID)
			return err
		}
		return nil
	})
	if err != nil {
		log.Printf("[owner-consent] could not keep a request for the owner: %v", err)
		jsonError(w, "the request for the owner could not be kept", statusForUnreadable(err, http.StatusInternalServerError))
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

// signOwnerConsentAsk is ask's exact bytes, signed as action 9's are.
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
	sig, err := login.SignAsk(unsigned, seed)
	if err != nil {
		return nil, err
	}
	return injectSig(unsigned, sig)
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
