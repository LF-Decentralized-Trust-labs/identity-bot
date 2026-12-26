package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"time"

	keri "github.com/grapeid/keri-go"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/witnessproto"
	"identity-agent-core/drivers"
	"identity-agent-core/login"
	"identity-agent-core/store"
)

// An identity that holds its own key signs the events it writes into its own log.
//
// Several things this Identity Agent does append an interaction to the identity's key
// log: approving a delegated identity, opening a credential registry, issuing a
// credential into it, revoking one. Each was stored with no signature, so the
// log this Identity Agent publishes carried events nobody had been shown to authorise,
// and a verifier refuses such a log — the approval of an AI agent, and every
// grant, then proved nothing to anybody but this machine.
//
// Where this Identity Agent holds the identity's key — an organisation holds its own —
// it signs the event's serialised bytes when it writes it. Where the key lives
// on another device, it cannot, and says so: the event is stored unsigned and
// the log is reported as unverified until that device signs it.
//
// signature is the one the engine made or checked over exactly these bytes, or
// empty where there is none yet. One that a request brings is never passed on
// here: nothing would have checked it, and an event kept with a signature that
// does not verify breaks the log for everything after it.
func (s *CoreServer) saveOwnInteraction(
	aid string, ixn map[string]interface{}, rawB64 string, sn int, signature string,
) error {
	rec, err := s.ownInteractionRecord(aid, ixn, rawB64, sn, signature)
	if err != nil {
		return err
	}
	return s.keepAnEntryOf(aid, func() error { return s.DataStore.SaveEvent(rec) })
}

// interactAndKeep makes an interaction in the key log the engine holds under name
// and keeps it, in one: where it is not kept, for a recovery or because the store
// fails, the engine does not hold it either, and the next entry follows the last
// one kept.
//
// It is kept with the engine's own signature, checked over its bytes. Nobody else
// can have signed it: its bytes are made here. Where the key is on another device
// the engine signs nothing, so nothing is made; such an event comes through
// /events/prepare and /events/commit, or is signed there and taken up.
func (s *CoreServer) interactAndKeep(name string, data []interface{}) (*drivers.DriverInteractResponse, error) {
	keeper, ok := s.KeriDriver.(drivers.KELKeeper)
	if !ok {
		return nil, fmt.Errorf("this engine cannot keep its key log")
	}
	return keeper.InteractKept(name, data, func(k drivers.KELKeep) error {
		var ixn map[string]interface{}
		if err := json.Unmarshal(k.Raw, &ixn); err != nil {
			return err
		}
		return s.saveOwnInteraction(k.AID, ixn, base64.StdEncoding.EncodeToString(k.Raw), k.SN, k.Signature)
	})
}

// issueAndKeep issues a credential outside a registry, its anchor made and kept
// as interactAndKeep does.
func (s *CoreServer) issueAndKeep(issuer string, claims map[string]interface{}, schemaSAID, holder string,
	edges map[string]interface{}) (*drivers.DriverIssueCredentialResponse, error) {
	builder, ok := s.KeriDriver.(credentialBuilder)
	if !ok {
		return nil, fmt.Errorf("this engine cannot build a credential apart from its anchor")
	}
	acdc, said, err := builder.BuildCredential(issuer, claims, schemaSAID, holder, edges)
	if err != nil {
		return nil, err
	}
	seal, err := credentialSeal(said)
	if err != nil {
		return nil, err
	}
	ixn, err := s.interactAndKeep(issuer, []interface{}{seal})
	if err != nil {
		return nil, err
	}
	return &drivers.DriverIssueCredentialResponse{AID: issuer, AcdcSaid: said,
		AcdcJsonB64: base64.StdEncoding.EncodeToString(acdc), IxnRawBytesB64: ixn.RawBytesB64, IxnSaid: ixn.Said,
		IxnEvent: ixn.IxnEvent, SequenceNumber: ixn.SequenceNumber}, nil
}

// keepAnOwnEntry has record write an entry of the key log of the identity held
// here, with what is kept beside it, and refuses while a recovery is being put
// back or its put-back is not finished (recovery.Service.KeepAKeyChange): the
// entry would be removed with the log. Entries of any other log go through
// keepAnEntryOf. record writes to the store and asks no witness and no person: an
// engine calls this from its keep, before it holds the entry itself.
func (s *CoreServer) keepAnOwnEntry(record func() error) error {
	return s.recoveryService().KeepAKeyChange(record)
}

// keepAnEntryOf is keepAnOwnEntry for an entry of the key log of aid, which may
// be another than the identity held here: one with a contact, an owner
// identity's, the record identity's. Those are also refused while a recovery may
// still be put back (recovery.Service.KeepInAnotherLog).
func (s *CoreServer) keepAnEntryOf(aid string, record func() error) error {
	if id, err := s.DataStore.GetIdentity(); err == nil && id != nil && id.AID == aid {
		return s.keepAnOwnEntry(record)
	}
	return s.recoveryService().KeepInAnotherLog(record)
}

// ownInteractionRecord is the stored form of an interaction this identity
// wrote, signed where this Identity Agent holds the key, for a caller that has
// to keep it together with something else.
func (s *CoreServer) ownInteractionRecord(
	aid string, ixn map[string]interface{}, rawB64 string, sn int, signature string,
) (store.EventRecord, error) {
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		return store.EventRecord{}, fmt.Errorf("no identity to write an event for")
	}
	if rawB64 == "" {
		return store.EventRecord{}, fmt.Errorf("the event's serialised bytes were not supplied, so it could never be signed or checked")
	}
	if sn < 0 {
		sn = sequenceOf(ixn)
	}
	body, _ := json.Marshal(ixn)
	rec := store.EventRecord{
		AID:            aid,
		SequenceNumber: sn,
		EventType:      "ixn",
		EventJSON:      string(body),
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		RawBytesB64:    rawB64,
		CesrSignature:  signature,
	}
	if aid == identity.AID {
		rec.PublicKey, rec.NextKeyDigest = identity.PublicKey, identity.NextKeyDigest
		if rec.CesrSignature == "" {
			sig, serr := s.signOwnEventBytes(rawB64)
			if serr == nil {
				sig, serr = s.atItsPlaceAmongTheKeys(aid, identity.PublicKey, sig)
			}
			if serr != nil {
				log.Printf("[keri] event %d of %s is stored unsigned: %v", sn, aid, serr)
			} else {
				rec.CesrSignature = sig
			}
		}
	}
	return rec, nil
}

// signOwnEventBytes signs an event's serialised bytes with this identity's
// current key, when this Identity Agent holds it.
func (s *CoreServer) signOwnEventBytes(rawB64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(rawB64)
	if err != nil {
		return "", fmt.Errorf("the event bytes are unreadable: %w", err)
	}
	seed, err := s.identitySigningSeed()
	if err != nil {
		return "", fmt.Errorf("this Identity Agent does not hold the identity's key: %w", err)
	}
	return signEventBytes(raw, seed)
}

// signEventBytes is the one way an event's serialised bytes are signed: a CESR
// signature over exactly those bytes, so a verifier holding only the bytes and
// the key checks it.
func signEventBytes(raw, seed []byte) (string, error) {
	if len(raw) == 0 {
		return "", fmt.Errorf("there are no event bytes to sign")
	}
	return login.SignString(string(raw), seed)
}

func sequenceOf(ev map[string]interface{}) int {
	n, err := witnessproto.SequenceNumber(ev)
	if err != nil {
		return 0
	}
	return n
}

// storedKelForVerifying is an identity's key log as it is stored — each event
// with the bytes it was published as and the signature over them — in the form
// the engine checks as a log rather than only as a chain of parsed records.
func (s *CoreServer) storedKelForVerifying(aid string) ([]map[string]interface{}, error) {
	events, err := s.DataStore.GetEvents(aid)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]interface{}, 0, len(events))
	for _, ev := range events {
		m := map[string]interface{}{}
		_ = json.Unmarshal([]byte(ev.EventJSON), &m)
		m["raw_bytes_b64"] = ev.RawBytesB64
		m["cesr_signature"] = ev.CesrSignature
		out = append(out, m)
	}
	return out, nil
}

// warnAboutUnprovableEvents says once, at startup, when this identity's own log
// holds events nobody else could verify — stored without the bytes they were
// serialised as, or without a signature over them. Anything anchored after such
// an event, an AI agent's approval or grant among them, is refused by a verifier,
// and without this the only trace is a denial logged much later for some other
// reason. An identity whose log was written before its events were signed has to
// be founded again; one whose key lives on another device needs that device to
// sign them.
func warnAboutUnprovableEvents(aid string, events []store.EventRecord) {
	var unprovable []int
	for _, ev := range events {
		if ev.RawBytesB64 == "" || ev.CesrSignature == "" {
			unprovable = append(unprovable, ev.SequenceNumber)
		}
	}
	if len(unprovable) == 0 {
		return
	}
	log.Printf("[keri] %d of %d events in the log of %s carry no signature or no bytes (sequence numbers %v). "+
		"Nobody else can verify this log past the first of them, so AI agent grants and credentials anchored "+
		"after it will be refused. An identity written before its events were signed must be founded again.",
		len(unprovable), len(events), aid, unprovable)
}

// atItsPlaceAmongTheKeys is sig, made by key, as an interaction of aid
// carries it: indexed at key's place where the newest establishment event of
// aid's stored log lists several keys (an organisation's machine key beside
// its owners'), since a signature that does not say which key made it is then
// refused; as it is otherwise.
func (s *CoreServer) atItsPlaceAmongTheKeys(aid, key, sig string) (string, error) {
	events, err := s.DataStore.GetEvents(aid)
	if err != nil {
		return "", err
	}
	var keys []string
	for _, e := range events {
		raw, err := base64.StdEncoding.DecodeString(e.RawBytesB64)
		if err != nil {
			continue
		}
		if ev, err := keri.ParseEvent(raw); err == nil && ev.Establishment() {
			keys = ev.Keys
		}
	}
	if len(keys) < 2 {
		return sig, nil
	}
	at := slices.Index(keys, key)
	if at < 0 {
		return "", fmt.Errorf("%s is not among the keys %s's events are signed by", key, aid)
	}
	c, err := drivers.ReadControllerSignature(sig)
	if err != nil {
		return "", err
	}
	return keri.EncodeIndexedSignature(c.Raw, keri.SamePlace(at))
}
