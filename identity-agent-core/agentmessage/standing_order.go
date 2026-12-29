package agentmessage

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"identity-agent-core/iacrypto"
)

// StandingOrder names an order an owner approved, under which the Identity
// Agent sends an AI agent a task by itself (ADR-096). It is carried by the
// entries the Identity Agent writes itself in the conversation of one run, the
// first, which gives the task, and the close that ends it. Neither has a
// sender's proof of another kind: the Identity Agent's countersignature over a
// record that names the approval is the whole proof. It is the Identity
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
	if at, err := time.Parse(time.RFC3339, o.Due); err != nil || at.Year() == 0 || at.UTC().Format(time.RFC3339) != o.Due {
		return errors.New(`a standing order's due is RFC 3339 in UTC, whole seconds, ending in "Z"`)
	}
	return nil
}

// CheckStandingOrder checks an entry the Identity Agent writes under a standing
// order, in one of two forms (ADR-096): its ask to one of the AI agents it
// holds, the first entry of the conversation, or its close of that
// conversation, a later entry to the same AI agent, which carries no words.
// Either carries the order and nothing that belongs to another kind of sender. identityAgent is
// the Identity Agent the reader trusts, never one the record names, so a
// record that an AI agent countersigns for itself is refused.
//
// It does not check the countersignature (Open does), the words against
// body_hash, that the order is one in force, when its run was due, or that a
// close names the order and the AI agent its conversation was opened with:
// those are the reader's.
func (r Record) CheckStandingOrder(identityAgent string) error {
	if r.StandingOrder == nil {
		return errors.New("the entry names no standing order")
	}
	if identityAgent == "" || namesPersonOrPeer(identityAgent) {
		return errors.New("a standing order is checked against an Identity Agent's identifier")
	}
	if r.From != identityAgent || r.OpenedBy != identityAgent {
		return errors.New("an entry under a standing order is from the Identity Agent, which opened its conversation")
	}
	if r.To == "" || r.To == identityAgent || namesPersonOrPeer(r.To) {
		return errors.New("an entry under a standing order is to an AI agent the Identity Agent holds")
	}
	// Every field a record under an order may hold. A field named nowhere
	// here, one added to Record later included, refuses it.
	allowed := Record{MessageID: r.MessageID, Conversation: r.Conversation, Seq: r.Seq, PrevHash: r.PrevHash,
		IATime: r.IATime, Kind: r.Kind, From: r.From, To: r.To, BodyHash: r.BodyHash, OpenedBy: r.OpenedBy,
		StandingOrder: r.StandingOrder}
	if !reflect.DeepEqual(r, allowed) {
		return errors.New("an entry under a standing order carries the order and no depth, earlier message, other sender's proof, computer, grant, person, refusal, outcome or notice")
	}
	if r.Conversation == "" {
		return errors.New("an entry under a standing order is in a conversation")
	}
	switch r.Kind {
	case KindAsk:
		if r.Seq != 1 || r.PrevHash != "" {
			return errors.New("an ask under a standing order opens its conversation")
		}
		if _, err := iacrypto.DecodeQB64("E", r.BodyHash, 32); err != nil || r.BodyHash == HashBody(nil) {
			return errors.New("an ask under a standing order carries a task, named by its digest")
		}
	case KindClose:
		if r.Seq < 2 || r.PrevHash == "" {
			return errors.New("a close under a standing order follows the entries of its conversation")
		}
		if r.BodyHash != HashBody(nil) {
			return errors.New("a close carries no words")
		}
	default:
		return errors.New("an entry under a standing order is an ask or a close")
	}
	return r.StandingOrder.check()
}

// namesPersonOrPeer says whether a party is written as a person or as another
// Identity Agent's AI agent, well formed or not, as the schema decides it.
func namesPersonOrPeer(party string) bool {
	return strings.HasPrefix(party, PersonPrefix) || strings.HasPrefix(party, PeerPrefix)
}
