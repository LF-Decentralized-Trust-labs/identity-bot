package server

import (
	"crypto/ed25519"
	"fmt"
	"time"

	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/keyderivation"
	"identity-agent-core/login"

	keri "github.com/grapeid/keri-go"
)

// The key a person owns an organisation with, and what it commits to.
//
// It is purpose 7 of the key derivation contract (contracts/key-derivation/):
// a key made from the person's root and the identifier by which the
// organisation's key log names this owner, which is the person's own
// identifier with that organisation. It is a different key from that
// identifier's own (purpose 2), so the key in an organisation's list of keys
// is never the key that signs the person's sign-ins, vouch or statements.
//
// For each generation it will rotate into, an owner commits to a classical
// digest AND a post-quantum digest of the same generation (ADR-061 section 6),
// so the two count once, for that owner, under a ceremony's weighted
// next-keys threshold. The phrase alone makes every generation again, given
// the owner's identifier, and which generation is next is read from the
// organisation's own key log, never from a counter here (ownerGenerationIn).

// ownerCommitment is what a phone commits to for one key generation.
type ownerCommitment struct {
	Classical   string // digest of the classical key of that generation
	PostQuantum string // digest of the post-quantum key of that generation
}

// ownerKeyAt is this person's owner key of [generation] for the organisation
// whose log names them as [owner].
func ownerKeyAt(root []byte, owner string, generation uint32) (ed25519.PrivateKey, error) {
	return keyderivation.Ed25519Key(root, keyderivation.OrganisationOwner, 0, []byte(owner), generation)
}

// ownerCommitmentAt is the commitment this device makes to [generation] of
// its owner key as [owner]. Nothing secret leaves it: both halves are digests.
func ownerCommitmentAt(root []byte, owner string, generation uint32) (ownerCommitment, error) {
	key, err := ownerKeyAt(root, owner, generation)
	if err != nil {
		return ownerCommitment{}, fmt.Errorf("make the owner key of generation %d: %w", generation, err)
	}
	defer zero(key)
	classical, err := iacrypto.NextKeyDigest(iacrypto.VerkeyQB64(key.Public().(ed25519.PublicKey)))
	if err != nil {
		return ownerCommitment{}, fmt.Errorf("commit to the owner key of generation %d: %w", generation, err)
	}
	pq, err := keyderivation.DerivePostQuantumKey(root, keyderivation.OrganisationOwner, 0, []byte(owner), generation)
	if err != nil {
		return ownerCommitment{}, fmt.Errorf("commit to the post-quantum owner key of generation %d: %w", generation, err)
	}
	return ownerCommitment{Classical: classical, PostQuantum: pq.Digest}, nil
}

// ownerKeySearchPastTheLast is how far past the last generation the
// organisation's log names the search for this owner's next one goes.
const ownerKeySearchPastTheLast = 64

// ownerGenerationIn is the generation of this person's owner key that the
// next establishment event of the organisation whose verified log is [events]
// reveals for [owner]: the generation the newest establishment event commits
// to, or, where it commits to none of this owner's, the one after the last
// the log names (0 for an owner it has never named). The search stops at
// ownerKeySearchPastTheLast generations past the last one the log names.
func ownerGenerationIn(root []byte, owner string, events []*keri.Event) (uint32, error) {
	var newest *keri.Event
	named := map[string]bool{}
	for _, ev := range events {
		if ev.Establishment() {
			newest = ev
			for _, k := range ev.Keys {
				named[k] = true
			}
		}
	}
	if newest == nil {
		return 0, fmt.Errorf("the organisation's key log has no establishment event")
	}
	committed := map[string]bool{}
	for _, d := range newest.NextDigest {
		committed[d] = true
	}
	last := -1
	for g := 0; g <= last+ownerKeySearchPastTheLast; g++ {
		key, err := ownerKeyAt(root, owner, uint32(g))
		if err != nil {
			return 0, err
		}
		qb := iacrypto.VerkeyQB64(key.Public().(ed25519.PublicKey))
		zero(key)
		d, err := iacrypto.NextKeyDigest(qb)
		if err != nil {
			return 0, err
		}
		if committed[d] {
			return uint32(g), nil
		}
		if named[qb] {
			last = g
		}
	}
	return uint32(last + 1), nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// isABlake3Digest reports whether [d] is written as a KERI digest: a code of
// one character, "E", and 43 characters of URL-safe base64. A device is
// believed about which key it holds, never about what a digest looks like.
func isABlake3Digest(d string) bool {
	if len(d) != 44 || d[0] != 'E' {
		return false
	}
	for _, c := range d[1:] {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// aRotationCommitsTo refuses (with the reason) a rotation that does not carry
// [want] in its next digests. A phone that signed a rotation without its
// post-quantum digest would have signed away the commitment it made, and one
// without its classical digest would have signed away its own next key.
func aRotationCommitsTo(ev *keri.Event, want ownerCommitment) string {
	has := map[string]bool{}
	for _, d := range ev.NextDigest {
		has[d] = true
	}
	switch {
	case !has[want.Classical]:
		return "that rotation does not commit to the next key this device derived, so signing it would hand this device's place to a key it does not hold"
	case !has[want.PostQuantum]:
		return "that rotation leaves out this device's post-quantum commitment, so signing it would drop the protection this device asked for"
	}
	return ""
}

// checkTheDigestsSent is what the organisation's side refuses of what an
// invited owner's device sent, with the reason, or "" when it will do. A
// post-quantum digest is optional (an owner whose device made none is held to
// its classical key alone), but one sent must be a digest, must not be the
// classical one again, and in a hand-over must come with its partner for the
// second rotation: half a commitment would put two shapes of owner into one
// weighted threshold.
//
// Optional here is safe only because the device decides for itself: when asked
// to sign, it derives its own classical and post-quantum next digests and
// refuses a rotation missing either (aRotationCommitsTo), so a digest stripped
// on the way in yields a ceremony its device will not sign, never a weaker
// commitment. That check is the gate; this one only keeps out malformed input.
func checkTheDigestsSent(handOver bool, nextPublicKey string, more CeremonyExtras) string {
	if more.NextPostQuantumDigest == "" {
		if more.AfterNextPostQuantumDigest != "" {
			return "a post-quantum commitment for the second rotation came without one for the first"
		}
		return ""
	}
	if !isABlake3Digest(more.NextPostQuantumDigest) {
		return "the post-quantum commitment sent is not a digest"
	}
	if classical, err := keri.NextDigest(nextPublicKey); err == nil && more.NextPostQuantumDigest == classical {
		return "the post-quantum commitment sent is the classical one again"
	}
	if handOver {
		if more.AfterNextPostQuantumDigest == "" {
			return "this ceremony hands the identity over, so the post-quantum commitment for the second rotation is needed too, and was not sent"
		}
	}
	if more.AfterNextPostQuantumDigest != "" {
		if !isABlake3Digest(more.AfterNextPostQuantumDigest) {
			return "the post-quantum commitment for the second rotation is not a digest"
		}
		if more.AfterNextPostQuantumDigest == more.NextPostQuantumDigest {
			return "the same post-quantum commitment was sent for both rotations"
		}
	}
	return ""
}

// theOrganisationsVerifiedEvents reads aid's key log at oobi, checks its
// signatures from its founding on, and returns its events in order.
func theOrganisationsVerifiedEvents(aid, oobi string) ([]*keri.Event, error) {
	if oobi == "" {
		return nil, fmt.Errorf("no introduction was given for %s, so its key log cannot be read", aid)
	}
	records, err := fetchKELWith(siteClient(15*time.Second, oobi), oobi)
	if err != nil || len(records) == 0 {
		return nil, fmt.Errorf("%s's key log could not be read: %v", aid, err)
	}
	msgs, err := drivers.SignedMessagesFromRecords(records)
	if err != nil {
		return nil, fmt.Errorf("%s's key log does not prove itself: %w", aid, err)
	}
	if _, err := drivers.VerifiedLogOf(aid, msgs); err != nil {
		return nil, fmt.Errorf("%s's key log does not check out: %w", aid, err)
	}
	events := make([]*keri.Event, 0, len(records))
	for i, rec := range records {
		rawB64, _ := rec["raw_bytes_b64"].(string)
		raw, err := drivers.DecodeRawBytes(rawB64)
		if err != nil {
			return nil, fmt.Errorf("event %d of %s's key log: %w", i, aid, err)
		}
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			return nil, fmt.Errorf("event %d of %s's key log: %w", i, aid, err)
		}
		events = append(events, ev)
	}
	return events, nil
}

// theVerifiedParty is the named party aid, verified from its own key log
// (login.Handler.VerifyParty), before any key is made with it.
func (s *CoreServer) theVerifiedParty(aid, oobi, delegatorOOBI string) (login.VerifiedParty, error) {
	if s.verifyParty != nil {
		return s.verifyParty(aid, oobi, delegatorOOBI)
	}
	if s.loginHandler == nil {
		return login.VerifiedParty{}, fmt.Errorf("no login engine to verify %s with", aid)
	}
	return s.loginHandler.VerifyParty(aid, oobi, delegatorOOBI)
}

// theOrganisationsEvents is the organisation's verified key log, in order.
func (s *CoreServer) theOrganisationsEvents(aid, oobi string) ([]*keri.Event, error) {
	if s.organisationsEvents != nil {
		return s.organisationsEvents(aid, oobi)
	}
	return theOrganisationsVerifiedEvents(aid, oobi)
}
