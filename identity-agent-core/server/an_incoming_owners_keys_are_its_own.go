package server

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/internal/oneform"
	"identity-agent-core/login"
)

// An owner brought in by a ceremony is listed in the rotation with a key and
// a pair of next-key digests. Those are proved to be that owner identity's own
// by the identity itself, never taken on the organisation's word (ADR-087
// Amendment 6, rule 6).
//
// THE PROOF. When the person brought in accepts their invitation, their
// device signs a binding statement (anOwnersBindingStatement) with the key
// their owner identity's log puts in force. It names the organisation, the
// establishment event the ceremony starts from (its digest and sequence
// number), the ceremony its invitation named, the identity, the owner key it takes part with, the pair of next
// digests beside it, and the name the person shows. The organisation keeps the
// statement, the signature and the identity's key log with the acceptance, and
// serves them with the ceremony's terms. Each existing owner's device checks
// the log, then the signature by the key the log puts in force, that the
// statement is for this organisation at the place this rotation starts from,
// and only then takes the key and pair it names as that owner's. A rotation
// listing anything else at that owner's place is refused, and so is a
// statement made for another organisation, or for another ceremony of this
// one.
//
// So an existing owner's device never signs a rotation that lists keys the
// organisation's Identity Agent holds at an incoming owner's place, and the
// machine never holds an owner's place or meets the next threshold without
// the owners.
//
// WHO IT IS. A statement proves only that an identity signed it. An
// organisation's Identity Agent could make an identity of its own and accept
// an invitation as it, and that identity's statement would hold. So each
// statement gives a comparison code (theComparisonCode), which the phone of
// the person brought in shows when they accept, and each existing owner's
// device shows for the statement the terms serve. The two people compare the
// codes over a channel the organisation does not carry (in person, or a call),
// and the device signs a rotation that brings an owner in only where its
// person confirmed that owner's code. The name a device shows is the one the
// statement carries, once its signature is checked, never the label typed when
// the ceremony started.
//
// AN OWNER NAMED NOW WHO TAKES PART binds the same way. The rotation lists,
// at their place, the key the log committed to for them and a new pair of
// next digests, and the key alone shows only that it is the one committed
// to: whoever learned it could list it with a pair of their own. So that
// owner's device signs the same statement, with the key it reveals, naming
// the organisation, the establishment event, the ceremony, that key and the
// new pair. The organisation's Identity Agent checks it when the owner hands
// in their keys (aBindingDoesNotHold) and serves it with the terms, and every
// owner's device, an incoming owner's included, refuses a rotation that
// reveals another owner's key with a key or pair their statement does not
// name, or with no statement (theRevealingOwnersUnbound). The key it reveals
// is the one the log committed to, so no key log is needed to check it. A
// carried owner reveals nothing and signs nothing.

// ownerBindingRole names a binding statement.
const ownerBindingRole = "an_owner_taking_part_binds_their_keys"

// anOwnersBindingStatement is what an owner taking part in a rotation signs
// when it accepts: the one-form text of these fields. An owner brought in
// signs it with its identity's key in force, an owner named now with the
// key it reveals.
type anOwnersBindingStatement struct {
	// Organisation is the identifier of the organisation whose rotation
	// brings the owner in.
	Organisation string
	// PriorSAID and PriorSN are the organisation's newest establishment event
	// when the person accepted: the event whose next threshold the rotation
	// meets, and which a ceremony started from.
	PriorSAID string
	PriorSN   uint64
	// OwnerAID is the owner identity the rotation names, and OwnerKey,
	// OwnerNextDigest and OwnerNextPostQuantumDigest the key and pair listed
	// for it.
	OwnerAID                   string
	OwnerKey                   string
	OwnerNextDigest            string
	OwnerNextPostQuantumDigest string
	// Name is the name the person shows the other owners, as their device's
	// profile gives it; empty where they show none.
	Name string
	// Ceremony is the ownership ceremony the invitation the person accepted
	// named, so a statement made for one ceremony is never taken in another
	// from the same establishment event.
	Ceremony string
}

// text is the statement as signed.
func (b anOwnersBindingStatement) text() ([]byte, error) {
	return oneform.Text(map[string]string{
		"role":                           ownerBindingRole,
		"organisation":                   b.Organisation,
		"prior_said":                     b.PriorSAID,
		"prior_sn":                       strconv.FormatUint(b.PriorSN, 16),
		"owner_aid":                      b.OwnerAID,
		"owner_key":                      b.OwnerKey,
		"owner_next_digest":              b.OwnerNextDigest,
		"owner_next_post_quantum_digest": b.OwnerNextPostQuantumDigest,
		"name":                           b.Name,
		"ceremony":                       b.Ceremony,
	})
}

// readTheBindingStatement is the statement text names, refused where it is
// not one: another role, a field missing or added, or not in the one form.
func readTheBindingStatement(text string) (anOwnersBindingStatement, error) {
	var f map[string]string
	if err := json.Unmarshal([]byte(text), &f); err != nil || f["role"] != ownerBindingRole {
		return anOwnersBindingStatement{}, fmt.Errorf("it is not a statement binding an owner's keys")
	}
	sn, err := strconv.ParseUint(f["prior_sn"], 16, 64)
	if err != nil {
		return anOwnersBindingStatement{}, fmt.Errorf("its prior_sn is not a sequence number")
	}
	b := anOwnersBindingStatement{Organisation: f["organisation"], PriorSAID: f["prior_said"], PriorSN: sn,
		OwnerAID: f["owner_aid"], OwnerKey: f["owner_key"], OwnerNextDigest: f["owner_next_digest"],
		OwnerNextPostQuantumDigest: f["owner_next_post_quantum_digest"], Name: f["name"], Ceremony: f["ceremony"]}
	again, err := b.text()
	if err != nil || string(again) != text {
		return anOwnersBindingStatement{}, fmt.Errorf("it is not written in the one form, with exactly its fields")
	}
	if b.Organisation == "" || b.PriorSAID == "" || b.Ceremony == "" || b.OwnerAID == "" || b.OwnerKey == "" ||
		!isABlake3Digest(b.OwnerNextDigest) || !isABlake3Digest(b.OwnerNextPostQuantumDigest) {
		return anOwnersBindingStatement{}, fmt.Errorf("it leaves out the organisation, the place, the ceremony, the identity, or its keys")
	}
	return b, nil
}

// theComparisonCode is the code two people compare to know that the statement
// one owner's device checked is the one the other's phone made: 20 decimal
// digits in five groups of four, from the SHA-256 digest of the statement as
// signed. Each group is the digest's next four bytes, read as an unsigned
// big-endian number, modulo 10000. That is about 66 bits: to have another
// identity's statement give the same code, somebody has to try about 2^66
// statements (ADR-087 Amendment 6, rule 6).
func theComparisonCode(statement []byte) string {
	sum := sha256.Sum256(statement)
	groups := make([]string, 5)
	for i := range groups {
		groups[i] = fmt.Sprintf("%04d", binary.BigEndian.Uint32(sum[4*i:4*i+4])%10000)
	}
	return strings.Join(groups, " ")
}

// anOwnersBinding is an incoming owner's proof that the keys a ceremony lists
// for them are theirs: the binding statement exactly as signed, the owner
// identity's signature over it, and that identity's key log. It names no
// invitation code, so it is served to every owner taking part.
type anOwnersBinding struct {
	Statement string                   `json:"statement"`
	Signature string                   `json:"signature"`
	KEL       []map[string]interface{} `json:"kel"`
}

// anIncomingOwner is one owner the person agreed to bring in, with the proof
// their terms gave for them and the comparison code the person confirmed.
type anIncomingOwner struct {
	AID string `json:"aid"`
	anOwnersBinding
	// ComparedCode is the code of this owner's statement as the person
	// confirmed it matched the one the owner's own phone showed. A device
	// signs nobody in whose code was not confirmed.
	ComparedCode string `json:"compared_code"`
	// RotationSignature is this owner's own indexed signature over the
	// rotation, as the terms served it once their device signed. An owner
	// brought in signs before the owners named now: a device whose owner is
	// named now signs nobody in whose signature is not here and does not
	// verify (theIncomingOwnersSigned).
	RotationSignature string `json:"rotation_signature"`
}

// aRevealingOwner is an owner named now who takes part in a rotation, with
// the statement binding the key they reveal and their new pair, signed by
// that key. It carries no key log: the key is the one the organisation's log
// committed to for them.
type aRevealingOwner struct {
	AID string `json:"aid"`
	anOwnersBinding
}

// refusedAsARevealingOwnerUnbound is the refusal code where a rotation
// reveals the key of an owner named now with a key or pair that owner did
// not bind with the key they reveal.
const refusedAsARevealingOwnerUnbound = "an_owner_who_reveals_a_key_did_not_bind_their_pair"

// whatARevealedKeySigned is the binding statement aid signed with the key it
// names, or why the proof does not hold: the statement is not one, names
// another identity, or that key did not sign it.
func whatARevealedKeySigned(aid string, b anOwnersBinding) (anOwnersBindingStatement, string) {
	none := anOwnersBindingStatement{}
	st, err := readTheBindingStatement(b.Statement)
	if err != nil {
		return none, fmt.Sprintf("what %s is said to have signed is not the statement an owner taking part makes: %v", aid, err)
	}
	if st.OwnerAID != aid {
		return none, fmt.Sprintf("the statement given for %s was signed for another identity", aid)
	}
	pub, err := login.DecodeVerkey(st.OwnerKey)
	if err != nil {
		return none, fmt.Sprintf("the key %s's statement names is not a key", aid)
	}
	if ok, err := login.VerifyString(b.Statement, b.Signature, pub); err != nil || !ok {
		return none, fmt.Sprintf("%s's statement is not signed by the key it names", aid)
	}
	return st, ""
}

// theBindingIsNotAt is why st binds its keys somewhere other than place, or
// "": another organisation, another event of its key history, another
// ceremony. The one check of where a statement binds, for every owner.
func theBindingIsNotAt(st anOwnersBindingStatement, place aBindingPlace) string {
	switch {
	case st.Organisation != place.Organisation:
		return fmt.Sprintf("%s bound their keys to another organisation", st.OwnerAID)
	case st.PriorSAID != place.PriorSAID || st.PriorSN != place.PriorSN:
		return fmt.Sprintf("%s bound their keys to a change from another event of the organisation's key history "+
			"(%s at %d, and this rotation follows %s at %d)", st.OwnerAID, st.PriorSAID, st.PriorSN, place.PriorSAID, place.PriorSN)
	case st.Ceremony != place.Ceremony:
		return fmt.Sprintf("%s bound their keys in another ceremony than the one this device's invitation names", st.OwnerAID)
	}
	return ""
}

// theRevealingOwnersProved is each owner in revealed, with the key and pair
// they bound at place with the key they reveal, or why one is not proved.
// Whether the rotation lists exactly those is theRevealingOwnersUnbound's.
func theRevealingOwnersProved(revealed []aRevealingOwner, place aBindingPlace) (map[string]drivers.NamedOwner, string) {
	if len(revealed) > mostOwnersARotationIsCheckedFor {
		return nil, fmt.Sprintf("%d owners revealing a key is more than this device checks", len(revealed))
	}
	proved := make(map[string]drivers.NamedOwner, len(revealed))
	for _, r := range revealed {
		if _, twice := proved[r.AID]; twice || r.AID == "" {
			return nil, fmt.Sprintf("an owner revealing a key is unnamed or named twice (%q)", r.AID)
		}
		st, why := whatARevealedKeySigned(r.AID, r.anOwnersBinding)
		if why == "" {
			why = theBindingIsNotAt(st, place)
		}
		if why != "" {
			return nil, why
		}
		proved[r.AID] = drivers.NamedOwner{AID: r.AID, Key: st.OwnerKey, Next: []string{st.OwnerNextDigest, st.OwnerNextPostQuantumDigest}}
	}
	return proved, ""
}

// theRevealingOwnersUnbound is why the rotation raw, which keeps the rules
// against the organisation's log kel (whatRule6RefusesOf), reveals the key
// of an owner named now, other than me, with a key or pair that owner did
// not bind (proved, from theRevealingOwnersProved), or "". This device's own
// place is checked against the keys it makes; a carried owner reveals
// nothing.
func theRevealingOwnersUnbound(kel []map[string]interface{}, raw []byte, me string, proved map[string]drivers.NamedOwner) string {
	before, err := drivers.OwnersWithKeys(kel)
	if err != nil {
		return "the organisation's key history does not pair each of its owners with a key"
	}
	var fields map[string]interface{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return "that rotation is unreadable"
	}
	after, err := drivers.OwnersWithKeys(append(kel[:len(kel):len(kel)], fields))
	if err != nil {
		return "that rotation does not pair every owner it names with one key and one pair of next keys"
	}
	logged := map[string]drivers.NamedOwner{}
	for _, o := range before {
		logged[o.AID] = o
	}
	for _, o := range after {
		prior, named := logged[o.AID]
		if !named || o.AID == me || (o.Key == prior.Key && slices.Equal(o.Next, prior.Next)) {
			continue
		}
		bound, ok := proved[o.AID]
		switch {
		case !ok:
			return fmt.Sprintf("that rotation reveals the key of %s, an owner now, and lists a new pair for them, and no statement "+
				"of theirs signed with that key binds it: only that owner says what their next keys are", o.AID)
		case bound.Key != o.Key || !slices.Equal(bound.Next, o.Next):
			return fmt.Sprintf("that rotation lists %s with a key or next keys other than the ones they bound with the key they reveal", o.AID)
		}
	}
	return ""
}

// theIncomingOwnersSigned is why the rotation raw (ev) is not yet signed by
// every owner it brings in, or "" when it is. Each owner's signature must sit
// at the place the rotation lists the key their identity bound (proved, from
// theIncomingOwnersProved) and verify over raw. A device whose own owner is
// one of those brought in (redeemer) asks nothing of the others: owners
// brought in sign in any order among themselves, and before the owners named
// now, so no owner named now signs a change somebody brought in has not
// agreed to with their own key.
func theIncomingOwnersSigned(raw []byte, ev *keri.Event, added []anIncomingOwner, proved map[string]drivers.NamedOwner, redeemer string) string {
	if _, incoming := proved[redeemer]; incoming {
		return ""
	}
	for _, a := range added {
		owner, ok := proved[a.AID]
		if !ok {
			return fmt.Sprintf("%s, brought in by this change, was not proved", a.AID)
		}
		if a.RotationSignature == "" {
			return fmt.Sprintf("%s, brought in by this change, has not signed it yet: an owner brought in signs "+
				"before the owners named now, so this device waits for their signature", a.AID)
		}
		sig, err := keri.ParseIndexedSignature(a.RotationSignature)
		if err != nil || sig.At.Index < 0 || sig.At.Index >= len(ev.Keys) || ev.Keys[sig.At.Index] != owner.Key {
			return fmt.Sprintf("the signature given for %s is not at the place this rotation lists their key", a.AID)
		}
		pub, err := login.DecodeVerkey(owner.Key)
		if err != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(pub), raw, sig.Raw) {
			return fmt.Sprintf("the signature given for %s does not verify over this rotation", a.AID)
		}
	}
	return ""
}

// aBindingPlace is where a rotation bringing owners in goes: the
// organisation, and its newest establishment event before the rotation.
type aBindingPlace struct {
	Organisation string
	PriorSAID    string
	PriorSN      uint64
	// Ceremony is the ceremony this device's own invitation named.
	Ceremony string
}

// theBindingOf is what an acceptance proves about the owner keys it gives,
// as the organisation keeps it.
func theBindingOf(a SignerAcceptance) *anOwnersBinding {
	if a.OwnerBinding == "" {
		return nil
	}
	return &anOwnersBinding{Statement: a.OwnerBinding, Signature: a.OwnerBindingSignature, KEL: a.OwnerKEL}
}

// theIncomingOwnersProved is each owner in added, with the key and pair its
// own identity signed for at place, or why one is not proved. An identity
// named twice is refused, and so is one whose comparison code the person did
// not confirm.
func (s *CoreServer) theIncomingOwnersProved(added []anIncomingOwner, place aBindingPlace) (map[string]drivers.NamedOwner, string) {
	if len(added) > mostOwnersARotationIsCheckedFor {
		return nil, fmt.Sprintf("%d owners brought in is more than this device checks", len(added))
	}
	proved := make(map[string]drivers.NamedOwner, len(added))
	for _, in := range added {
		if in.AID == "" {
			return nil, "an owner brought in is not named"
		}
		if _, twice := proved[in.AID]; twice {
			return nil, fmt.Sprintf("%s is brought in twice", in.AID)
		}
		b, why := s.whatAnIdentitySigned(in.AID, in.anOwnersBinding)
		if why == "" {
			why = theBindingIsNotAt(b, place)
		}
		if why != "" {
			return nil, why
		}
		if in.ComparedCode == "" {
			return nil, fmt.Sprintf("the comparison code of %s was not confirmed, so this device does not know they are "+
				"the person meant; compare it with the code their phone shows", in.AID)
		}
		if in.ComparedCode != theComparisonCode([]byte(in.Statement)) {
			return nil, fmt.Sprintf("the comparison code confirmed for %s is not the code of the statement their identity signed", in.AID)
		}
		proved[in.AID] = drivers.NamedOwner{AID: in.AID, Key: b.OwnerKey, Next: []string{b.OwnerNextDigest, b.OwnerNextPostQuantumDigest}}
	}
	return proved, ""
}

// whatAnIdentitySigned is the binding statement aid's identity signed, or
// why the proof does not hold: the statement is not one, names another
// identity, or the identity's log does not put in force a key that signed it.
func (s *CoreServer) whatAnIdentitySigned(aid string, b anOwnersBinding) (anOwnersBindingStatement, string) {
	none := anOwnersBindingStatement{}
	st, err := readTheBindingStatement(b.Statement)
	if err != nil {
		return none, fmt.Sprintf("what %s is said to have signed is not the statement an owner brought in makes: %v", aid, err)
	}
	if st.OwnerAID != aid {
		return none, fmt.Sprintf("the statement given for %s was signed for another identity", aid)
	}
	if len(b.KEL) == 0 || len(b.KEL) > login.MaxKeyLogEvents {
		return none, fmt.Sprintf("the key log given for %s has %d events; one of 1 to %d is checked", aid, len(b.KEL), login.MaxKeyLogEvents)
	}
	if err := s.aKeyLogAndSignatureProveControl(aid, "", b.KEL, b.Signature, []byte(b.Statement)); err != nil {
		return none, fmt.Sprintf("%s did not sign for the keys listed for them: %v", aid, err)
	}
	return st, ""
}

// theNewestEstablishmentOf is the newest establishment event among events:
// where an owner brought in binds their keys.
func theNewestEstablishmentOf(events []*keri.Event) *keri.Event {
	var newest *keri.Event
	for _, ev := range events {
		if ev.Establishment() {
			newest = ev
		}
	}
	return newest
}
