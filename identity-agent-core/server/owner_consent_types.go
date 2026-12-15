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
	"unicode"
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
// characters. A quotation mark inside the name is shown as an apostrophe, so
// the name cannot close its own quote and go on as words of the sentence: an
// AI agent named `Ada” is given nothing new. “Ada` is shown as one name.
func QuotedLabel(name string) string {
	name = strings.Map(func(c rune) rune {
		if strings.ContainsRune(quotationMarks, c) {
			return '\''
		}
		return c
	}, oneLineOf(name))
	if r := []rune(name); len(r) > 40 {
		name = cutBefore(r, 39) + "…"
	}
	return "“" + name + "”"
}

// quotationMarks are the marks that open or close a quotation and could be
// read as ending the quote QuotedLabel puts a name in: the double ones in all
// their forms, and the angle quotes. A single quote (an apostrophe) cannot
// end a double quote and is kept, as in "Rob's".
const quotationMarks = "\"“”„‟«»‹›〝〞〟＂″‶"

// oneLineOf is name on one line, its runs of space one space, with every
// other character that is not shown as itself (notShownAsItself) dropped, so
// "kettle" with a zero-width space in it is "kettle". A joiner that shapes the
// word it is in (a Persian word, a Sinhala conjunct, an emoji sequence) is
// kept: it is how the name is written.
func oneLineOf(name string) string {
	rs := []rune(name)
	kept := make([]rune, 0, len(rs))
	for i, c := range rs {
		switch {
		case unicode.IsSpace(c):
			kept = append(kept, ' ')
		case notShownAsItself(rs, i):
		default:
			kept = append(kept, c)
		}
	}
	return strings.Join(strings.Fields(string(kept)), " ")
}

// cutBefore is the first n runes of r, without a joiner left at the end where
// the cut took the character it joined.
func cutBefore(r []rune, n int) string {
	cut := r[:n]
	for len(cut) > 0 && (cut[len(cut)-1] == zeroWidthJoiner || cut[len(cut)-1] == zeroWidthNonJoiner) {
		cut = cut[:len(cut)-1]
	}
	return string(cut)
}
