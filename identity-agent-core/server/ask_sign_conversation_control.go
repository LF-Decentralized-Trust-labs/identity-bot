package server

// t = 9 -> sign_conversation_control. The OWNER's half of "an owner the key
// log names closes or limits a conversation from their own device"
// (ADR-077, amendment of 2026-12-13, decisions 4 and 5);
// an_owner_ends_a_conversation_from_their_device.go is the Identity Agent's.
//
// Everything that decides whether to show anything is checked here, before a
// screen: the Ask is served from where the Identity Agent's key log is, it has
// not expired, and the statement is for that Identity Agent, from an owner
// identity this device minted for it and still holds, signed by that owner
// identity's key, of a kind an owner signs, to nobody, for the words given. What
// the person sees is built only from what was checked, and `parties`, which is
// the asker's own word and is said to be. Consent is asked every time.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"identity-agent-core/agentmessage"
	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
	"identity-agent-core/store"
)

func init() { registerAsk(ActionSignConversationControl, conversationControlAsk{}) }

type conversationControlAsk struct{}

func (conversationControlAsk) Action() string { return "sign_conversation_control" }

type conversationControlPayload struct {
	Agent      string                       `json:"agent"`
	AgentOOBI  string                       `json:"agent_oobi"`
	Statement  agentmessage.PersonStatement `json:"statement"`
	Words      string                       `json:"words"`
	Salt       string                       `json:"salt"`
	Parties    string                       `json:"parties"`
	SignerOOBI string                       `json:"signer_oobi"`
	Nonce      string                       `json:"nonce"`
	Expiry     string                       `json:"expiry"`
}

// noOwnerIdentityHere is said when this device holds no owner identity for the
// Identity Agent that asks.
const noOwnerIdentityHere = "This device holds no owner identity for the Identity Agent that asks, so there is nothing here to sign it with."

// conversationControlChecked is what the checks found: the payload, the owner
// identity that signs, and the words.
type conversationControlChecked struct {
	p     conversationControlPayload
	owner store.MachineOwnerIdentity
	words []byte
}

// readConversationControl checks everything about the Ask that does not need
// a person (decision 4), in one place for Preview and Execute.
func (s *CoreServer) readConversationControl(ctx AskContext) (conversationControlChecked, error) {
	var p conversationControlPayload
	if err := json.Unmarshal(ctx.AskBytes, &p); err != nil {
		return conversationControlChecked{}, errors.New("this request is not readable")
	}
	st := p.Statement
	if p.Agent == "" || p.Nonce == "" {
		return conversationControlChecked{}, errors.New("this request does not say who is asking")
	}
	// Answered only where the Identity Agent's key log is served: a genuine Ask
	// served again from somewhere else collects nothing.
	// The key log is at the very address the Ask was served under, path and
	// all, so another tenant of a shared URL relay host cannot serve a copy.
	if !sameOOBIHost(ctx.Base, p.AgentOOBI) || strings.TrimRight(p.AgentOOBI, "/") != strings.TrimRight(ctx.Base, "/")+"/public/oobi/"+p.Agent {
		return conversationControlChecked{}, errors.New("this request was not served from the Identity Agent it names")
	}
	// Signed by that Identity Agent's own key: the scan layer checked the Ask's
	// signature against the key signer_oobi's log gives, so it must be agent's.
	if strings.TrimRight(p.SignerOOBI, "/") != strings.TrimRight(p.AgentOOBI, "/") {
		return conversationControlChecked{}, errors.New("this request is not signed by the Identity Agent it names")
	}
	if err := login.CheckExpiry(p.Expiry, time.Now()); err != nil {
		return conversationControlChecked{}, err
	}
	if st.Agent != p.Agent {
		return conversationControlChecked{}, errors.New("the statement is for another Identity Agent than the one asking")
	}
	if st.Nonce != p.Nonce {
		return conversationControlChecked{}, errors.New("the statement is for another request than this one")
	}
	switch st.Kind {
	case agentmessage.PersonKindClose, agentmessage.PersonKindLimit:
	default:
		return conversationControlChecked{}, errors.New("an owner is asked here only to close a conversation or limit it")
	}
	if st.To != "" || st.InReplyTo != "" || st.RangeFirst != "" || st.RangeLast != "" || st.Audience != "" {
		return conversationControlChecked{}, fmt.Errorf("a %s is to nobody and answers nothing", st.Kind)
	}
	var words []byte
	if st.Kind == agentmessage.PersonKindLimit {
		if _, err := agentmessage.ParseTurnLimit([]byte(p.Words)); err != nil {
			return conversationControlChecked{}, err
		}
		words = []byte(p.Words)
	} else if p.Words != "" {
		return conversationControlChecked{}, fmt.Errorf("a %s carries no words", st.Kind)
	}
	// The device makes the salt (Execute), so the Ask carries none and the
	// statement asked has no fingerprint yet.
	if p.Salt != "" || st.Fingerprint != "" {
		return conversationControlChecked{}, errors.New("the salt of a person's statement is made by the person's own device")
	}
	if len(p.Parties) > maxPartiesLine || strings.ContainsAny(p.Parties, "\r\n") || shownAudience(orNone(p.Parties)) != nil {
		return conversationControlChecked{}, errors.New("what the request says of the conversation cannot be shown as it is")
	}
	// From an owner identity this device minted for that Identity Agent, still
	// held, with no duplicity known, signed by its own key.
	owner, known, err := s.DataStore.MachineOwnerIdentity(st.From)
	if err != nil {
		return conversationControlChecked{}, errors.New("this device's owner identities cannot be read")
	}
	if !known || owner.GivenUpFor != "" || owner.DuplicitousAt != nil || owner.AnchoredM != p.Agent {
		return conversationControlChecked{}, errors.New(noOwnerIdentityHere)
	}
	pub, err := s.ownerIdentityPublicKey(owner)
	if err != nil {
		return conversationControlChecked{}, errors.New("this device cannot use that owner identity's key right now, so it cannot sign this")
	}
	raw, err := iacrypto.KeyFromVerkeyQB64(pub)
	if err != nil || st.Signer != iacrypto.NonTransferableAIDQB64(raw) {
		return conversationControlChecked{}, errors.New("the statement names another key than the owner identity's")
	}
	// Well formed once its time is filled in.
	probe := st
	probe.Time = time.Now().UTC().Format(time.RFC3339)
	probeSalt, err := agentmessage.NewSalt()
	if err != nil {
		return conversationControlChecked{}, err
	}
	if probe.Fingerprint, err = agentmessage.Fingerprint(probeSalt, words); err != nil {
		return conversationControlChecked{}, err
	}
	if err := probe.Check(); err != nil {
		return conversationControlChecked{}, err
	}
	return conversationControlChecked{p: p, owner: owner, words: words}, nil
}

// whatItDoes is decision 5's plain words for each kind.
func whatItDoes(kind, words string) string {
	switch kind {
	case agentmessage.PersonKindClose:
		return "Close this conversation. Every ask still unanswered in it ends."
	}
	return "Raise this conversation's turn limit to " + words + "."
}

func (conversationControlAsk) Preview(s *CoreServer, ctx AskContext) (GenericPreview, error) {
	c, err := s.readConversationControl(ctx)
	if err != nil {
		return GenericPreview{}, err
	}
	st := c.p.Statement
	// The Identity Agent by the name this device's records give it, or by its
	// identifier when they give none.
	name, known := shortSAID(c.p.Agent), false
	if ct, err := s.DataStore.GetContact(c.p.Agent); err == nil && ct != nil && ct.Alias != "" {
		name, known = ct.Alias, true
	}
	details := []PreviewDetail{
		{Label: "Identity Agent", Value: name},
		{Label: "Conversation (a reference, nothing to check)", Value: st.Conversation},
		{Label: "What it does", Value: whatItDoes(st.Kind, string(c.words))},
	}
	if c.p.Parties != "" {
		details = append(details, PreviewDetail{Label: "Who is in it, as the Identity Agent says", Value: c.p.Parties})
	}
	standing := "You hold the owner identity this Identity Agent answers to."
	if !known {
		standing += " This device has no name for it, so it is shown by its identifier."
	}
	return GenericPreview{
		T: ActionSignConversationControl, Action: "sign_conversation_control",
		Title:        "End or change a conversation as its owner",
		Subtitle:     "Asked by " + name,
		Counterparty: c.p.Agent, CounterpartyName: name,
		Details: details,
		Warning: standing + " Your signature is made with that owner identity's key and cannot be taken back. Approve only if you mean it.",
	}, nil
}

func (conversationControlAsk) Execute(s *CoreServer, ctx AskContext, d ScanDecision) (map[string]interface{}, error) {
	c, err := s.readConversationControl(ctx)
	if err != nil {
		return nil, err
	}
	callback := strings.TrimRight(ctx.Base, "/") + "/api/conversation-control/callback?session=" + ctx.Token
	if !d.Approved {
		// Told to the asker so it can say so; advisory, and nothing is signed.
		_ = s.postStatementAnswer(callback, map[string]interface{}{"nonce": c.p.Nonce, "declined": true})
		return map[string]interface{}{"ok": true, "declined": true}, nil
	}
	seed, err := s.ownerIdentitySigningSeed(c.owner)
	if err != nil {
		return nil, errors.New("this device cannot use that owner identity's key right now")
	}
	defer clear(seed)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	st := c.p.Statement
	st.Time = time.Now().UTC().Format(time.RFC3339)
	salt, err := agentmessage.NewSalt()
	if err != nil {
		return nil, err
	}
	if st.Fingerprint, err = agentmessage.Fingerprint(salt, c.words); err != nil {
		return nil, err
	}
	if err := st.Check(); err != nil {
		return nil, err
	}
	verkey, err := iacrypto.MachineVerkeyForKey(pub)
	if err != nil {
		return nil, err
	}
	sig, err := iacrypto.MachineSignatureQB64(pub, ed25519.Sign(priv, st.Bytes()))
	if err != nil {
		return nil, err
	}
	// Checked as the Identity Agent will check it, so a fault here is said
	// here and not as a refusal there.
	if err := agentmessage.VerifyPerson(st, verkey, sig); err != nil {
		return nil, fmt.Errorf("the signature made here does not check: %w", err)
	}
	if !bytes.Equal(pub, mustKey(verkey)) {
		return nil, errors.New("the key changed while signing")
	}
	answer := map[string]interface{}{"nonce": c.p.Nonce, "statement": st, "verkey": verkey, "signature": sig,
		"salt": base64.RawURLEncoding.EncodeToString(salt)}
	if err := s.postStatementAnswer(callback, answer); err != nil {
		return nil, err
	}
	return map[string]interface{}{"ok": true, "signed": true, "conversation": st.Conversation, "kind": st.Kind}, nil
}

// mustKey is the raw key of a verkey made here, or nil.
func mustKey(verkey string) []byte {
	raw, err := iacrypto.KeyFromVerkeyQB64(verkey)
	if err != nil {
		return nil
	}
	return raw
}
