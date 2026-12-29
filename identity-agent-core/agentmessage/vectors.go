package agentmessage

import (
	_ "embed"
	"encoding/json"

	"identity-agent-core/didcomm"
	"identity-agent-core/internal/vectorseeds"
)

// messageVectors are statements a body signs, and a short conversation as the
// Identity Agent countersigned and chained it, worked through from fixed
// inputs and fixed keys: the file another implementation of a body, or of a
// verifier of a conversation, tests itself against. It ships inside this
// module so a Go implementation reads the same file instead of keeping a copy.
//
//go:embed message-vectors.json
var messageVectors []byte

// MessageVectorSet is the published set of message vectors.
type MessageVectorSet struct {
	About string `json:"about"`

	// The body's Ed25519 machine key, from a fixed seed.
	SeedHex string `json:"seed_hex"`
	Host    string `json:"host"`
	Verkey  string `json:"verkey"`

	Statements []struct {
		Name      string    `json:"name"`
		Statement Statement `json:"statement"`
		// Body is the words; BodyHash in the statement is their digest.
		Body      string `json:"body"`
		Signed    string `json:"signed"`
		Signature string `json:"signature"`
	} `json:"statements"`
	RefusedStatements []struct {
		Name      string    `json:"name"`
		Statement Statement `json:"statement"`
	} `json:"refused_statements"`
	// OpeningGrants are a grant's resource constraints and the AI agent an
	// opening ask is toward, with whether the grant lets it open one. An
	// opening names whom it may open toward and how often, outright: a missing
	// "to" constraint is not leave to open toward anyone (ADR-047, Amendment 3).
	OpeningGrants []struct {
		Name        string                 `json:"name"`
		Constraints map[string]interface{} `json:"constraints"`
		To          string                 `json:"to"`
		Allowed     bool                   `json:"allowed"`
	} `json:"opening_grants"`
	// TierStripped is a tiered ask as a reader that does not know tiers sees
	// it: Statement has no tier, TierRemoved is the one it lost, and Signature
	// is the body's over the statement with that tier. The signature must not
	// verify the statement as given, and must verify it with the tier put back.
	TierStripped []struct {
		Name        string    `json:"name"`
		Statement   Statement `json:"statement"`
		Body        string    `json:"body"`
		TierRemoved string    `json:"tier_removed"`
		Signature   string    `json:"signature"`
	} `json:"tier_stripped"`

	// Countersigner is the messaging keys, from these seeds, of the AI agent
	// every entry below is from, which countersigns them.
	CountersignerSeeds vectorseeds.Seeds `json:"countersigner_seeds"`
	Countersigner      didcomm.DID       `json:"countersigner"`

	// Conversation is entries in order. Every value is reproducible: the
	// body's statement and signature, the record, the countersigned envelope
	// (Ed25519 and ML-DSA-65 both sign deterministically) and the hash each
	// entry is chained by.
	Conversation []struct {
		Body     string            `json:"body"`
		Record   Record            `json:"record"`
		Envelope *didcomm.Envelope `json:"envelope"`
		Hash     string            `json:"hash"`
	} `json:"conversation"`

	// Person is a person's message: the request a paired app signed, and the
	// entry the organisation countersigns for it. The request holds characters
	// a JSON encoder escapes and is laid out with spaces, so a reader that
	// takes it from anywhere but request_bytes gets other bytes than were
	// signed.
	Person struct {
		// The app's Ed25519 machine key, from a fixed seed.
		ControllerSeedHex string `json:"controller_seed_hex"`
		// Request is the JSON the app signed, as text.
		Request string `json:"request"`
		// Body is the words; BodyHash in the record is their digest.
		Body string `json:"body"`
		// The organisation's messaging keys, from these seeds.
		CountersignerSeeds vectorseeds.Seeds `json:"countersigner_seeds"`
		Countersigner      didcomm.DID       `json:"countersigner"`
		Record             Record            `json:"record"`
		Envelope           *didcomm.Envelope `json:"envelope"`
		Hash               string            `json:"hash"`
		// NestedEnvelope is an entry as written before request_bytes: the
		// request nested as JSON, compacted and HTML-escaped by the
		// countersigning encoder. A reader still accepts it, by undoing that
		// escaping and holding the result to the signed digest.
		NestedRequest  string            `json:"nested_request"`
		NestedEnvelope *didcomm.Envelope `json:"nested_envelope"`
	} `json:"person"`

	// RefusedEntries are countersigned by the right keys and still refused.
	RefusedEntries []struct {
		Name     string            `json:"name"`
		Envelope *didcomm.Envelope `json:"envelope"`
	} `json:"refused_entries"`

	// CountersignedTo shows who a countersigned envelope is addressed to for each
	// kind of recipient a record has: an AI agent (itself), a person (the person's
	// identifier, the person: prefix removed), an AI agent another Identity Agent
	// holds (that Identity Agent, the peer: prefix and the AI agent removed: the
	// AI agent is named in the record) and nobody (the countersigner).
	CountersignedTo []struct {
		Name string `json:"name"`
		// RecordTo is the record's to.
		RecordTo string            `json:"record_to"`
		Envelope *didcomm.Envelope `json:"envelope"`
	} `json:"countersigned_to"`

	// StandingOrder is the first entry of a run the Identity Agent opened
	// under a standing order (ADR-096), and the Identity Agent's close of it,
	// each countersigned with the Identity Agent's messaging keys from these
	// seeds, with records that each differ from it in one thing and must be
	// refused. BodyLost is the Identity Agent's note, following that first
	// entry, that the computer holding the run's ask was lost: it goes to the
	// Identity Agent. Unreadable are entries under the order that its keys
	// countersigned and that carry what this form does not have: opening one is
	// refused.
	StandingOrder struct {
		CountersignerSeeds vectorseeds.Seeds `json:"countersigner_seeds"`
		Countersigner      didcomm.DID       `json:"countersigner"`
		Body               string            `json:"body"`
		Record             Record            `json:"record"`
		Envelope           *didcomm.Envelope `json:"envelope"`
		Hash               string            `json:"hash"`
		Refused            []RefusedRecord   `json:"refused"`
		Close              struct {
			Record   Record            `json:"record"`
			Envelope *didcomm.Envelope `json:"envelope"`
			Hash     string            `json:"hash"`
			Refused  []RefusedRecord   `json:"refused"`
		} `json:"close"`
		BodyLost struct {
			Record   Record            `json:"record"`
			Envelope *didcomm.Envelope `json:"envelope"`
			Hash     string            `json:"hash"`
		} `json:"body_lost"`
		Unreadable []struct {
			Name     string            `json:"name"`
			Envelope *didcomm.Envelope `json:"envelope"`
		} `json:"unreadable"`
	} `json:"standing_order"`
}

// MessageVectors returns the published message vectors.
func MessageVectors() (MessageVectorSet, error) {
	var v MessageVectorSet
	err := json.Unmarshal(messageVectors, &v)
	return v, err
}

// RefusedRecord is a record that must be refused, and what is wrong with it.
type RefusedRecord struct {
	Name   string `json:"name"`
	Record Record `json:"record"`
}
