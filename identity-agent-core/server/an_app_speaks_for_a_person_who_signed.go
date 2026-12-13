package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"identity-agent-core/agentmessage"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/trail"
)

// An app's back end speaks for a person it serves (browser -> app -> core,
// ADR-006, ADR-066, ADR-067).
//
// A browser never reaches this core. The person's browser talks to the app, and
// the app's back end talks to the core as the app, signed by its App Body key
// (an_app_signs_as_the_app.go), never as a controller. To speak FOR a person it
// adds, in headers so the signed body stays the words alone:
//
//	X-IA-Speaking-For      the person, by their identifier at the app's asset
//	X-IA-Person-Statement  the statement the person's browser key signed over a
//	                       salted fingerprint of the words (ADR-067): base64url
//	                       of the JSON agentmessage.PersonProof
//	X-IA-Person-Salt       the salt of that fingerprint, base64url
//
// The app's signature says the app asked. The person's says the person spoke.
// Both are needed, and an app that sends neither is refused: it has no one of
// its own to speak as. The three headers are not under the app's signature:
// the person's statement names the words, conversation, recipient and message
// it is for, is signed by the person's own key, and is spent once, so what the
// headers carry cannot be swapped for anything but that person's own word.
// Who the app may speak for is whoever the asset admits now, not one person its
// grant names. Whose a key is comes from the person's own sign-in, which the
// core recorded itself (a_browsers_key_...go), and one function reads a
// statement as a person's, trail.CheckAuthor, which is the one the trail's
// Write runs.
const (
	headerSpeakingFor     = "X-IA-Speaking-For"
	headerPersonStatement = "X-IA-Person-Statement"
	headerPersonSalt      = "X-IA-Person-Salt"
)

// ThePersonStatementThatSpoke is the person's own signed statement a request
// carried, as sent, when the request was an app speaking for a person, and the
// salt of its fingerprint: what trail.Write takes beside the words.
func ThePersonStatementThatSpoke(proof *coretypes.ControllerProof) (agentmessage.PersonProof, []byte, bool) {
	if proof == nil || len(proof.PersonStatement) == 0 {
		return agentmessage.PersonProof{}, nil, false
	}
	var p agentmessage.PersonProof
	if json.Unmarshal(proof.PersonStatement, &p) != nil {
		return agentmessage.PersonProof{}, nil, false
	}
	return p, proof.PersonSalt, true
}

// theWordsAPersonSays is what a request carrying a person's words says, read
// the way the route reads it: the words, and the conversation, kind, recipient,
// reply and message id the person's statement must name. Only the route that
// carries a person's words to an AI agent is one a person speaks on.
func theWordsAPersonSays(r *http.Request, body []byte) (words []byte, m agentmessage.PersonMessage, err error) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if r.Method != http.MethodPost || len(parts) != 5 || parts[0] != "api" || parts[1] != "mcp" ||
		parts[2] != "agents" || parts[3] == "" || parts[4] != "conversations" {
		return nil, m, errors.New("an app speaks for a person only to put their words to an AI agent, " +
			"which is the one thing a person signs a statement for here")
	}
	if json.Unmarshal(body, &m) != nil {
		return nil, m, errors.New("the message must be JSON")
	}
	return []byte(m.Body), m, nil
}

// theControlAPersonSigns is the route a person says a conversation is done on,
// or takes it back, or raises its turn limit: POST /api/mcp/conversations/{cid}
// followed by close, reopen or limit. It names the conversation and the kind of
// statement the person must have signed for it. Such a statement is to nobody and
// answers nothing (ADR-077); a close and a reopen carry no words, and a limit's
// words are the new limit.
func theControlAPersonSigns(r *http.Request) (conversation, kind string, ok bool) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if r.Method != http.MethodPost || len(parts) != 5 || parts[0] != "api" || parts[1] != "mcp" ||
		parts[2] != "conversations" || parts[3] == "" {
		return "", "", false
	}
	switch parts[4] {
	case agentmessage.PersonKindClose, agentmessage.PersonKindReopen, agentmessage.PersonKindLimit:
		return parts[3], parts[4], true
	}
	return "", "", false
}

// theListAPersonSigns says whether the request is the route a person lists
// their own conversations on: GET /api/people/me/conversations. The
// statement is for this one request, named by the request's nonce, which a GET
// carries in its query (the app's signature covers the target) and no other
// query value is allowed beside it.
func theListAPersonSigns(r *http.Request) (nonce string, ok bool) {
	if r.Method != http.MethodGet || strings.Trim(r.URL.Path, "/") != "api/people/me/conversations" {
		return "", false
	}
	return r.URL.Query().Get("nonce"), true
}

// thePersonAnAppSpeaksFor settles who an app speaks for: a person only, and only
// when every check below holds. A request that carries these headers and is not
// an app's is refused where it is read (thePersonAsking).
func (s *CoreServer) thePersonAnAppSpeaksFor(r *http.Request, app AppCaller, body []byte) (named coretypes.Signer, statement, salt []byte, err error) {
	return s.thePersonSpeaksFor(r, app, nil, body)
}

// thePersonSpeaksFor is thePersonAnAppSpeaksFor, and also the holder of a
// self-owned Identity Agent saying a conversation is done (holder non-nil,
// app unused): the same statement, held to the same checks, but only on the
// route a person closes, reopens or limits a conversation on, signed by the
// Identity Agent's own key, and standing as its owner (ADR-077 amendment).
func (s *CoreServer) thePersonSpeaksFor(r *http.Request, app AppCaller, holder *selfOwnedHolder, body []byte) (named coretypes.Signer, statement, salt []byte, err error) {
	who := strings.TrimSpace(r.Header.Get(headerSpeakingFor))
	raw := strings.TrimSpace(r.Header.Get(headerPersonStatement))
	rawSalt := strings.TrimSpace(r.Header.Get(headerPersonSalt))
	refuse := func(e error) (coretypes.Signer, []byte, []byte, error) {
		return coretypes.Signer{}, nil, nil, e
	}
	if who == "" || raw == "" || rawSalt == "" {
		return refuse(fmt.Errorf("an app speaks for a person with their own signed statement of what they said: %s, %s and %s are all needed",
			headerSpeakingFor, headerPersonStatement, headerPersonSalt))
	}
	js, derr := base64.RawURLEncoding.Strict().DecodeString(raw)
	if derr != nil {
		return refuse(errors.New("the person's statement is not base64url"))
	}
	salt, derr = base64.RawURLEncoding.Strict().DecodeString(rawSalt)
	if derr != nil {
		return refuse(errors.New("the person's salt is not base64url"))
	}
	var proof agentmessage.PersonProof
	if json.Unmarshal(js, &proof) != nil {
		return refuse(errors.New("the person's statement is unreadable"))
	}
	st := proof.Statement
	if st.From != who {
		return refuse(errors.New("the statement is from somebody else than the person the app names"))
	}

	// What the statement says is what the request is: the words under the salt,
	// and the conversation, kind, recipient, reply and message id of this route
	// and body. A statement signed for other words, or for another thing, is
	// not this request's.
	var (
		words []byte
		msg   agentmessage.PersonMessage
	)
	cid, controlKind, isControl := theControlAPersonSigns(r)
	if holder != nil && !isControl {
		return refuse(errors.New("the holder of a self-owned Identity Agent signs here only to close a conversation, " +
			"take a close back or raise its turn limit"))
	}
	listNonce, isList := theListAPersonSigns(r)
	if isList {
		// A list is for no conversation, to nobody, answers nothing and carries no
		// words, and its salted fingerprint is of no words, so a statement with no
		// salt is never taken. It is for this request, named by the nonce the
		// request carries, and for nothing else.
		words = nil
		q := r.URL.Query()
		switch {
		case len(q) != 1 || len(q["nonce"]) != 1 || listNonce == "":
			return refuse(errors.New("a list request carries one thing beside the statement: the nonce it is for"))
		case len(body) != 0:
			return refuse(errors.New("a list carries no words"))
		case st.Kind != agentmessage.PersonKindList:
			return refuse(fmt.Errorf("a statement of kind %q is not what this route takes: it takes a list", st.Kind))
		case st.To != "" || st.InReplyTo != "" || st.RangeFirst != "" || st.RangeLast != "":
			return refuse(errors.New("a list is to nobody and answers nothing"))
		case st.MessageID != listNonce:
			return refuse(errors.New("the statement is for another request than this one"))
		case st.Audience != app.Asset:
			// The statement names the one utility app it is for, and only that
			// utility app's back end may present it (ADR-072 Amendment 16).
			return refuse(errors.New("the statement is for another utility app than the one that presented it"))
		}
	} else if isControl {
		if json.Unmarshal(body, &msg) != nil {
			return refuse(errors.New("the request must be JSON"))
		}
		words = []byte(msg.Body)
		switch {
		case st.Kind != controlKind:
			return refuse(fmt.Errorf("a statement of kind %q is not what this route takes: it takes a %s", st.Kind, controlKind))
		case msg.Conversation != "" && msg.Conversation != cid:
			return refuse(errors.New("the request names another conversation than the route"))
		case st.Conversation != cid:
			return refuse(errors.New("the statement is for another conversation than the route's"))
		case st.To != "" || st.InReplyTo != "" || msg.To != "" || msg.InReplyTo != "":
			return refuse(fmt.Errorf("a %s is to nobody and answers nothing", controlKind))
		case controlKind != agentmessage.PersonKindLimit && len(words) != 0:
			return refuse(fmt.Errorf("a %s carries no words", controlKind))
		case controlKind == agentmessage.PersonKindLimit && len(words) == 0:
			return refuse(errors.New("a limit's words are the new limit"))
		case st.MessageID != msg.Nonce:
			return refuse(errors.New("the statement is for another message than the request's"))
		}
	} else {
		var werr error
		words, msg, werr = theWordsAPersonSays(r, body)
		if werr != nil {
			return refuse(werr)
		}
		if st.Kind != agentmessage.PersonKindMessage && st.Kind != agentmessage.PersonKindAsk {
			return refuse(fmt.Errorf("a statement of kind %q is not what this route takes: it takes a message or an ask", st.Kind))
		}
	}
	// The conversation is compared when the request names none too: a statement
	// is always for one conversation (its id is the person's to choose), so a
	// request that names none, which opens a new one, is not what any statement
	// said. The statement a person signed for c1 cannot open another.
	if !isControl && !isList {
		if st.Conversation != msg.Conversation {
			return refuse(errors.New("the statement is for another conversation than the request's, " +
				"and a request that opens one names the conversation the person signed for"))
		}
		// The AI agent is the one on the route the app called: a statement to agent
		// A is not delivered on agent B's route, whatever the body says.
		agent, isAgent := s.theAIAgentARouteNames(app.Params["id"])
		if !isAgent {
			return refuse(errors.New("the route does not name an AI agent of this Identity Agent that has an identifier its entries are addressed to"))
		}
		if st.To != agent {
			return refuse(errors.New("the statement is to another AI agent than the one the request is sent to"))
		}
		if st.To != msg.To || st.InReplyTo != msg.InReplyTo {
			return refuse(errors.New("the statement is to someone else than the request's, or answers something else"))
		}
		if st.MessageID != msg.Nonce {
			return refuse(errors.New("the statement is for another message than the request's"))
		}
	}

	// Then the statement is the person's: well formed, the key's signature, this
	// Identity Agent, a key the person's own sign-in at the app's asset named,
	// signed just now. Judged by the trail's one check.
	//
	// A list is the one statement whose key may speak at another utility app's
	// asset than the one that presents it: the person signed it, for this
	// audience, under the key of the sign-in at the asset whose conversations
	// they want listed, and the core lists that one party only.
	var roster trail.KeyRoster = keysSpeakingAt{s: s, asset: app.Asset}
	personAt := app.Asset
	var listedAt browserKeyRecord
	switch {
	case holder != nil:
		roster = holder
	case isList:
		roster = keysSpeakingAtTheirOwnAsset{s: s, found: &listedAt}
	}
	if verr := trail.CheckAuthor(trail.Write{Statement: st, Verkey: proof.Verkey, Signature: proof.Signature},
		s.thisIdentityAgentsIdentifier(), roster); verr != nil {
		return refuse(fmt.Errorf("the person's statement does not hold: %w", verr))
	}
	if ferr := trail.CheckFresh(st, time.Now()); ferr != nil {
		return refuse(fmt.Errorf("the person's statement does not hold: %w", ferr))
	}
	if cerr := agentmessage.CheckFingerprint(st.FingerprintVersion, salt, words, st.Fingerprint, false); cerr != nil {
		return refuse(fmt.Errorf("the statement is for other words than the request's: %w", cerr))
	}
	if used, uerr := s.rememberPersonStatement(st, proof.Signature, time.Now().UTC()); uerr != nil {
		return refuse(uerr)
	} else if used {
		return refuse(errors.New("this statement was already used"))
	}
	if holder != nil {
		return coretypes.Signer{AID: who, Standing: "owner", Name: "The owner"}, js, salt, nil
	}
	if isList {
		personAt = listedAt.Asset
	}
	return coretypes.Signer{AID: who, Standing: "member", Asset: personAt}, js, salt, nil
}

// theAIAgentARouteNames is the identifier a statement names an AI agent by, for
// the AI agent a route names, and whether the route names one. A route names it
// by its asset id, and the record, the statement and the verifier name it by the
// identifier its entries are addressed to (the asset's pairwise_aid), never the
// asset id. So it names none, and the request is refused, when no asset has that
// id, when the asset is not an AI agent, when it has no identifier yet, and when
// the asset cannot be read.
func (s *CoreServer) theAIAgentARouteNames(id string) (string, bool) {
	if s.assetHandler == nil {
		return "", false
	}
	a, found, err := s.assetHandler.Store.GetAsset(id)
	if err != nil || !found || a.AssetType != "ai_agent" || a.PairwiseAID == "" {
		return "", false
	}
	return a.PairwiseAID, true
}
