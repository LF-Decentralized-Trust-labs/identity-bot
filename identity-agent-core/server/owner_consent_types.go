package server

// Owner consent (Ask action 10, owner_consent): an owner approves, on the
// device that holds their key, an owner-only request their Identity Agent was
// asked for by somebody acting for them who may not make it themselves (a
// controller). ADR-094.
//
// The pieces, each in its own file:
//
//   - owner_consents.go: an add-on registers an act for a route it mounted;
//     a controller or the owner asks; this Identity Agent freezes the exact
//     request, signs an Ask that carries it, keeps the Ask's exact bytes and
//     serves them at /i/{token}.
//   - owner_consent_callback.go: the owner's device answers; this Identity
//     Agent checks the answer is the owner's key over this Ask and runs the
//     frozen request once.
//   - owner_consent_replay.go: running the frozen request through this
//     Identity Agent's own router, admitted by the gate as the owner's consent
//     and by nothing a caller can send.
//   - owner_consent_ask.go: the owner's device's half, the Ask handler: what
//     it checks and shows, and the signature it makes.
//
// This file holds only what those pieces share.

import (
	"context"
	"net/http"
	"strings"
	"time"

	"identity-agent-core/setupfile"
)

// ActionOwnerConsent is Ask action 10, owner_consent.
const ActionOwnerConsent = 10

// ownerConsentForm names the string an owner signs to consent to one Ask.
// A different statement from an owner's request (IA-REQ-V2), not a newer
// version of it: the gate's owner check never accepts it, so a consent cannot
// be presented as a plain owner request.
const ownerConsentForm = "IA-CONSENT-V1"

// ownerConsentLife is how long an Ask of action 10 waits for the owner.
const ownerConsentLife = 7 * 24 * time.Hour

// canonicalOwnerConsentOver is the exact text an owner signs to consent: the
// owner's request form's lines (the Identity Agent it is for, method, path,
// timestamp and the body's digest) and the digest of the exact Ask bytes the
// owner was shown (askDigest), which covers the words shown, who asked, the
// key state and the precondition. The one place the string is built.
func canonicalOwnerConsentOver(target, method, path, timestamp, bodyDigest, askDigest string) string {
	return strings.Join([]string{
		ownerConsentForm,
		target,
		strings.ToUpper(method),
		path,
		timestamp,
		bodyDigest,
		askDigest,
	}, "\n")
}

// FrozenRequest is the request an owner is asked to consent to, exactly as it
// will run: method, path, body, and the route's parameters by name.
type FrozenRequest struct {
	Method string
	Path   string
	Body   []byte
	Params map[string]string
}

// OwnerConsentAct is what an add-on registers for a route it mounted, so the
// owner can be asked for it.
type OwnerConsentAct struct {
	// Wording turns the frozen request into the plain lines the owner reads.
	// It reads only the request and this Identity Agent's own records. A name
	// somebody chose (an AI agent's, a machine's) is a quoted label of at most
	// 40 characters (QuotedLabel), outside the sentence's own words.
	Wording func(FrozenRequest) ([]string, error)
	// StateOf is the digest of the thing the act changes, checked when the
	// owner is asked and again just before the request runs; or, where no
	// check is needed, "" and the reason, which is shown in the Ask.
	StateOf func(FrozenRequest) (state, noneBecause string, err error)
}

// ownerConsentAsk is an Ask of action 10 as it travels. Its exact bytes,
// signature included, are what askDigest is taken of.
type ownerConsentAsk struct {
	V string `json:"v"`
	T int    `json:"t"`
	// Agent is the Identity Agent asking (its identifier), and AgentOOBI where
	// its key log is served. SignerOOBI names the same identifier: the Ask is
	// signed with this Identity Agent's own key in force.
	Agent        string             `json:"agent"`
	AgentOOBI    string             `json:"agent_oobi"`
	SignerOOBI   string             `json:"signer_oobi"`
	Nonce        string             `json:"nonce"`
	Dt           string             `json:"dt"`
	Expiry       string             `json:"expiry"`
	SessionToken string             `json:"session_token"`
	To           []string           `json:"to"`
	Params       ownerConsentParams `json:"params"`
	Sig          string             `json:"sig,omitempty"`
}

type ownerConsentParams struct {
	// Act is the registered route pattern, "METHOD /pattern".
	Act          string                   `json:"act"`
	Request      ownerConsentRequest      `json:"request"`
	Precondition ownerConsentPrecondition `json:"precondition"`
	Shown        []string                 `json:"shown"`
	AskedBy      ownerConsentAskedBy      `json:"asked_by"`
	// KeyState is the SAID of this Identity Agent's newest establishment event
	// when the Ask was made. A later one voids the Ask.
	KeyState string `json:"key_state"`
}

type ownerConsentRequest struct {
	Method     string `json:"method"`
	Path       string `json:"path"`
	BodyB64    string `json:"body_b64"`
	BodyDigest string `json:"body_digest"`
}

// ownerConsentPrecondition is exactly one of State (the digest StateOf gave)
// or None (why no check is needed).
type ownerConsentPrecondition struct {
	State string `json:"state,omitempty"`
	None  string `json:"none,omitempty"`
}

// ownerConsentAskedBy says who asked: a controller, by the label the owner
// gave it when they authorised it, or the owner.
type ownerConsentAskedBy struct {
	Kind  string `json:"kind"` // "controller" | "owner"
	Label string `json:"label,omitempty"`
	AID   string `json:"aid,omitempty"`
}

// ownerConsentAnswer is what the owner's device posts to the callback.
type ownerConsentAnswer struct {
	Nonce       string `json:"nonce"`
	Owner       string `json:"owner_aid"`
	Timestamp   string `json:"timestamp"`
	Signature   string `json:"signature"`
	SignaturePQ string `json:"signature_pq,omitempty"`
}

// The states an Ask of action 10 is stored in, and the outcomes a closed one
// carries. expired and void are computed when it is read, never stored.
const (
	ownerConsentPending   = "pending"
	ownerConsentExecuting = "executing"
	ownerConsentClosed    = "closed"

	outcomeDone          = "done"
	outcomeNotCarriedOut = "not_carried_out"
	outcomeUnknown       = "unknown"
	outcomeDeclined      = "declined"
	outcomeWithdrawn     = "withdrawn"
	outcomeExpired       = "expired"
	outcomeVoid          = "void"
)

// ownerConsentRecord is one Ask of action 10 as this Identity Agent keeps it.
type ownerConsentRecord struct {
	// ID is askDigest of Ask, the Ask's one identifier everywhere.
	ID    string `json:"id"`
	Token string `json:"token"`
	// Ask is the exact bytes served and signed over, never re-serialised.
	Ask          []byte                   `json:"ask"`
	Act          string                   `json:"act"`
	Method       string                   `json:"method"`
	Path         string                   `json:"path"`
	Body         []byte                   `json:"body"`
	BodyDigest   string                   `json:"body_digest"`
	Precondition ownerConsentPrecondition `json:"precondition"`
	KeyState     string                   `json:"key_state"`
	// Owner is the one owner the Ask is for (its `to`).
	Owner   string              `json:"owner"`
	AskedBy ownerConsentAskedBy `json:"asked_by"`
	Nonce   string              `json:"nonce"`

	State        string    `json:"state"`
	Outcome      string    `json:"outcome,omitempty"`
	Reason       string    `json:"reason,omitempty"`
	ResultStatus int       `json:"result_status,omitempty"`
	Created      time.Time `json:"created"`
	Expires      time.Time `json:"expires"`
	Closed       time.Time `json:"closed,omitempty"`
	// Consent is the owner's signed consent, kept as the record of it once
	// the request ran or was tried.
	Consent *ownerConsentProof `json:"consent,omitempty"`
}

// ownerConsentProof is the owner's consent as signed: the IA-CONSENT-V1
// string, the signature(s), and whose they are. It is what a credential
// issued under a consent keeps as its authorising request.
type ownerConsentProof struct {
	Owner       string `json:"owner"`
	Signed      string `json:"signed"`
	Signature   string `json:"signature"`
	SignaturePQ string `json:"signature_pq,omitempty"`
	AskDigest   string `json:"ask_digest"`
}

// How the gate says it admitted a request as the owner's consent.
const ownerConsented = "owner_consent"

// consentRemoteAddr is the address a request run on an owner's consent
// appears to come from: in-process, never a connection's. Distinct from
// sealedRemoteAddr so neither can be taken for the other.
const consentRemoteAddr = "192.0.2.2:0"

// ownerConsentedKey carries the owner's consent on a request this Identity
// Agent runs itself. A context value: nothing a caller sends can set it.
type ownerConsentedKey struct{}

// withOwnerConsent marks r, which this process built, as run on proof.
func withOwnerConsent(r *http.Request, proof ownerConsentProof) *http.Request {
	r.RemoteAddr = consentRemoteAddr
	return r.WithContext(context.WithValue(r.Context(), ownerConsentedKey{}, &proof))
}

// ownerConsentProofOf is the consent r runs on, where this process marked it.
// Both the context value and the in-process address must be present.
func ownerConsentProofOf(r *http.Request) (*ownerConsentProof, bool) {
	if r.RemoteAddr != consentRemoteAddr {
		return nil, false
	}
	p, ok := r.Context().Value(ownerConsentedKey{}).(*ownerConsentProof)
	return p, ok && p != nil
}

// QuotedLabel is a name somebody chose, as an owner is shown it: in quotes,
// on one line, without the characters that are not shown as themselves
// (notShownAsItself), so two names that read the same are the same, cut to 40
// characters. Nothing inside the name can read as the quote closing, so it
// cannot go on as words of the sentence (an AI agent named `Ada” is given
// nothing new. “Ada` is shown as one name): every mark that reads as a double
// quotation mark is shown as an apostrophe, and so is a run of two or more
// marks that read as single ones. One apostrophe is kept, as in "Rob's".
func QuotedLabel(name string) string {
	var b strings.Builder
	// run is the quote marks met since the last other character, and n how
	// many single marks they read as (a double one reads as two).
	var run []rune
	n := 0
	flush := func() {
		if n == 1 {
			b.WriteString(string(run))
		} else if n > 1 {
			b.WriteRune('\'')
		}
		run, n = run[:0], 0
	}
	for _, c := range oneLineOf(name) {
		switch {
		case strings.ContainsRune(doubleQuoteLike, c):
			run, n = append(run, c), n+2
		case strings.ContainsRune(singleQuoteLike, c):
			run, n = append(run, c), n+1
		default:
			flush()
			b.WriteRune(c)
		}
	}
	flush()
	name = b.String()
	if r := []rune(name); len(r) > 40 {
		name = cutBefore(r, 39) + "…"
	}
	return "“" + name + "”"
}

// doubleQuoteLike are the marks that read as a double quotation mark: those
// Unicode's confusables data (UTS #39, confusables.txt, 15.0.0) maps to two
// apostrophes, as it maps " “ ” themselves, letters other than modifier
// letters left out (the Yiddish double yod is a letter); and the other double
// and angle quotation marks (« » ‹ › „ 〝 〞 〟 ❝ ❞ ❠ ⹂ and the ornament
// quotes).
const doubleQuoteLike = "\u0022\u00ab\u00bb\u02ba\u02dd\u02ee\u02f6\u05f4\u1cd3\u201c\u201d\u201e\u201f\u2033\u2036\u2039\u203a\u275d\u275e\u2760\u2e42\u3003\u301d\u301e\u301f\uff02\U0001f676\U0001f677\U0001f678"

// singleQuoteLike are the marks that read as an apostrophe or single quote:
// those confusables.txt maps to one apostrophe, letters other than modifier
// letters left out (the Hebrew yod is a letter), and the single low and
// ornament quotes. One is kept as it is; two or more together read as a
// double quotation mark.
const singleQuoteLike = "\u0027\u0060\u00b4\u02b9\u02bb\u02bc\u02bd\u02be\u02c8\u02ca\u02cb\u02f4\u0374\u0384\u055a\u055d\u05f3\u07f4\u07f5\u1fbd\u1fbf\u1fef\u1ffd\u1ffe\u2018\u2019\u201a\u201b\u2032\u2035\u275b\u275c\uff07\uff40"

// oneLineOf is name on one line, its runs of space one space, with every
// other character that is not shown as itself (notShownAsItself) dropped, so
// "kettle" with a zero-width space in it is "kettle". A joiner that shapes the
// word it is in (a Persian word, a Sinhala conjunct, an emoji sequence) is
// kept: it is how the name is written. A character newer than the pinned
// Unicode facts (a recent emoji, say) cannot be judged, and is not dropped
// either, which would make "Ada🫩" read as "Ada": it is shown as the
// replacement mark �, so the owner sees that something is there.
func oneLineOf(name string) string {
	rs := []rune(name)
	kept := make([]rune, 0, len(rs))
	for i, c := range rs {
		switch {
		case setupfile.IsSpace(c):
			kept = append(kept, ' ')
		case !setupfile.Assigned(c):
			kept = append(kept, unknownCharacter)
		case notShownAsItself(rs, i):
		default:
			kept = append(kept, c)
		}
	}
	return strings.Join(strings.Fields(string(kept)), " ")
}

// unknownCharacter is shown for a character the pinned Unicode facts do not
// know: U+FFFD, the replacement character.
const unknownCharacter = '\ufffd'

// cutBefore is the first n runes of r, without a joiner left at the end where
// the cut took the character it joined.
func cutBefore(r []rune, n int) string {
	cut := r[:n]
	for len(cut) > 0 && (cut[len(cut)-1] == '\u200d' || cut[len(cut)-1] == '\u200c') {
		cut = cut[:len(cut)-1]
	}
	return string(cut)
}
