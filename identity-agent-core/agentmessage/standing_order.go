package agentmessage

import (
	"errors"
	"fmt"
	"time"

	"identity-agent-core/iacrypto"
)

// StandingOrder names an order an owner approved, under which the Identity
// Agent sends an AI agent a task by itself (ADR-096). It is carried by the
// first entry of the conversation the Identity Agent opens for one run, which
// has no sender's proof of another kind: the Identity Agent's countersignature
// over a record that names the approval is the whole proof. It is the Identity
// Agent's word that the owner approved, not the owner's signature. A field
// owner_proof is reserved for that signature: it is not part of this form, and
// a record that carries it is refused.
type StandingOrder struct {
	// OrderID names the order: 1 to MaxOrderID of A-Z, a-z, 0-9, "-" and "_".
	OrderID string `json:"order_id"`
	// OrderVersion counts the forms of the order, from 1.
	OrderVersion int `json:"order_version"`
	// OrderDigest is the digest of the AI agent's identifier and what was
	// ordered of it. A record's checker holds only that it is a digest.
	OrderDigest string `json:"order_digest"`
	// Due is when this run was planned: RFC 3339 in UTC, whole seconds, "Z".
	Due string `json:"due"`
	// ApprovedBy is the digest that names the owner's approval of the order.
	ApprovedBy string `json:"approved_by"`
}

// MaxOrderID bounds an order's identifier.
const MaxOrderID = 128

var errStandingOrderElsewhere = errors.New("an entry under a standing order is checked against the Identity Agent it is from (CheckStandingOrder)")

// check refuses an order whose fields are not all filled and well formed.
func (o StandingOrder) check() error {
	if len(o.OrderID) == 0 || len(o.OrderID) > MaxOrderID {
		return fmt.Errorf("a standing order's order_id is 1 to %d characters", MaxOrderID)
	}
	for _, c := range o.OrderID {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return errors.New(`a standing order's order_id holds only letters, digits, "-" and "_"`)
		}
	}
	if o.OrderVersion < 1 {
		return errors.New("a standing order's order_version counts from 1")
	}
	for name, d := range map[string]string{"order_digest": o.OrderDigest, "approved_by": o.ApprovedBy} {
		if _, err := iacrypto.DecodeQB64("E", d, 32); err != nil {
			return fmt.Errorf("a standing order's %s is not a digest: %w", name, err)
		}
	}
	if at, err := time.Parse(time.RFC3339, o.Due); err != nil || at.UTC().Format(time.RFC3339) != o.Due {
		return errors.New(`a standing order's due is RFC 3339 in UTC, whole seconds, ending in "Z"`)
	}
	return nil
}

// CheckStandingOrder checks an entry that opens a conversation under a
// standing order: that it is identityAgent's own ask to one of the AI agents it
// holds, the first entry of the conversation, and that it carries the order and
// nothing that belongs to another kind of sender (ADR-096). identityAgent is
// the Identity Agent the reader trusts, never one the record names: without
// that, any AI agent could write such an entry "from" itself and countersign
// it.
//
// It does not check the countersignature (Open does), the words against
// body_hash, that the order is one in force, or when its run was due: those
// are the reader's.
func (r Record) CheckStandingOrder(identityAgent string) error {
	if r.StandingOrder == nil {
		return errors.New("the entry names no standing order")
	}
	_, person := IsPerson(identityAgent)
	_, _, peer := IsPeer(identityAgent)
	if identityAgent == "" || person || peer {
		return errors.New("a standing order is checked against an Identity Agent's identifier")
	}
	if r.From != identityAgent || r.OpenedBy != identityAgent {
		return errors.New("an entry under a standing order is from the Identity Agent, which opened its conversation")
	}
	_, person = IsPerson(r.To)
	_, _, peer = IsPeer(r.To)
	if r.To == "" || r.To == identityAgent || person || peer {
		return errors.New("an entry under a standing order is to an AI agent the Identity Agent holds")
	}
	if r.Kind != KindAsk || r.Seq != 1 || r.Depth != 0 || r.InReplyTo != "" || r.PrevHash != "" || r.Conversation == "" {
		return errors.New("an entry under a standing order is an ask that opens its conversation, at depth 0, answering nothing")
	}
	if r.BodyHash == "" || r.BodyHash == HashBody(nil) {
		return errors.New("an entry under a standing order carries a task")
	}
	if r.Statement != nil || r.ControllerProof != nil || r.PersonProof != nil || r.PeerProof != nil ||
		r.HostSignature != "" || r.HostVerkey != "" || r.GrantSAID != "" || r.BodyGrade != "" || r.BodyCredential != "" ||
		r.Refusal != "" || r.CiphertextHash != "" || r.Person != nil || r.Outcome != nil || r.Notice != nil {
		return errors.New("an entry under a standing order carries the order and no other sender's proof, computer, grant, person, refusal, outcome or notice")
	}
	return r.StandingOrder.check()
}
