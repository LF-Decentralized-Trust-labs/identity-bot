package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"identity-agent-core/internal/boundedread"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/buildmode"
	"identity-agent-core/drivers"
	"identity-agent-core/keyderivation"
	"identity-agent-core/login"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// EnsureKeriContact is the FOUNDATIONAL LAYER under every transaction: when two Identity
// Agents interact for the first time they exchange OOBIs to establish each other's identity
// via KERI, and that exchange yields a contact. This resolves a counterparty's OOBI, validates
// its KEL, and ensures a contact record exists for it.
//
// On first contact it creates a baseline contact: ContactSource="keri",
// ContactCategory="transactional" (the floor tier — every counterparty you transact with is at
// least a transactional/KERI contact), with an HD-derived per-counterparty pairwise relationship
// AID. If a contact for that AID already exists it is returned as-is — the tier is NEVER
// downgraded (an escalated trusted/professional/general contact stays escalated). The KERI
// relationship data is the always-present base; a transaction's `t`-handler runs on top of it
// and may escalate the tier.
//
// Persistence: contacts are kept indefinitely for now (no expiry). Per-action TTLs are future
// work and will ride on the Ask's `t`, letting a repeat interaction skip a fresh OOBI exchange.
func (s *CoreServer) EnsureKeriContact(oobiURL string) (*store.ContactRecord, bool, error) {
	return s.ensureKeriContactIs(oobiURL, "")
}

// ensureKeriContactIs is EnsureKeriContact with the identity the caller expects
// to find there.
//
// An empty expectation means "whoever this turns out to be", which is right when
// the caller is resolving somebody it has not met. Where the caller ALREADY
// knows who should be at that address, it must say so here — checking afterwards
// is too late, because by then the record is written.
//
// That is not hypothetical. The DIDComm introduction path checked the answer
// against the sender AFTER calling this, with a comment saying the refusal
// existed to stop "an attempt to have us record a stranger under a name we
// already trust" — and the stranger was recorded anyway, every time, before the
// check ran. On an agent whose owner is named by its inception but has no sealed
// key, that record is what the owner's key resolves from.
func (s *CoreServer) ensureKeriContactIs(oobiURL, expected string) (*store.ContactRecord, bool, error) {
	return s.keriContactAt(oobiURL, expected, true)
}

// keriContactAt is ensureKeriContactIs, except that where mayAdd is false it
// adds nobody: a contact that is not held once the address has answered is
// refused.
func (s *CoreServer) keriContactAt(oobiURL, expected string, mayAdd bool) (*store.ContactRecord, bool, error) {
	if oobiURL == "" {
		return nil, false, fmt.Errorf("oobi_url is required")
	}
	if identity, _ := s.DataStore.GetIdentity(); identity != nil && strings.Contains(oobiURL, identity.AID) {
		return nil, false, fmt.Errorf("oobi points to our own identity")
	}

	// Resolve the OOBI (KERI identity establishment). The address came from a
	// peer, so it is fetched through the guarded client: the address actually
	// dialled is checked, there is no proxy and no redirect. A local address is
	// reached only where the owner's own settings allow it (their relay, or
	// IA_ALLOW_LOCAL_SITES) or it is the recorded address of this very contact.
	client := witness.GuardedClient(15*time.Second, ownerAllowsLocal(oobiURL) || s.oobiMayBeLocal(oobiURL, expected))
	resp, err := client.Get(oobiURL)
	if err != nil {
		return nil, false, fmt.Errorf("could not reach %s: %w", oobiURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body := boundedread.Snippet(resp.Body)
		return nil, false, fmt.Errorf("oobi resolution failed (%d): %s", resp.StatusCode, string(body))
	}
	var oobiData struct {
		AID       string                   `json:"aid"`
		PublicKey string                   `json:"public_key"`
		Alias     string                   `json:"alias"`
		KEL       []map[string]interface{} `json:"kel"`
		JCard     *store.JCard             `json:"jcard,omitempty"`
		Photo     string                   `json:"photo,omitempty"`
		// The backend this contact runs decides whether it can witness at all,
		// and the witness key is what an event names to designate it. Recorded
		// here because neither can be worked out later.
		BackendType string `json:"backend_type"`
		WitnessKey  string `json:"witness_key"`
		EntityType  string `json:"entity_type"`
		// Realm is "prod" or "dev", or absent on an agent built before the tag
		// existed. A cross-realm contact is refused below, so a development agent
		// and a production agent do not form a relationship by accident.
		Realm string `json:"realm,omitempty"`
	}
	if err := json.NewDecoder(boundedread.Reader(resp.Body, boundedread.OOBI)).Decode(&oobiData); err != nil {
		return nil, false, fmt.Errorf("invalid oobi response: %w", err)
	}
	if oobiData.AID == "" {
		return nil, false, fmt.Errorf("oobi response did not contain an AID")
	}
	// Before anything is recorded or written. A development-realm Identity Agent
	// and a production-realm one run against disjoint infrastructure and must not
	// form a relationship across the two; the realm tag on the handshake is what
	// makes an accidental crossing fail here with a reason rather than silently.
	if peerRealmRefused(buildmode.Mode(), oobiData.Realm) {
		return nil, false, fmt.Errorf("%s", crossRealmMessage(oobiData.AID, oobiData.Realm))
	}
	// Before anything is written. See ensureKeriContactIs.
	if expected != "" && oobiData.AID != expected {
		return nil, false, fmt.Errorf(
			"the address given belongs to %s, not to %s, so nothing was recorded",
			oobiData.AID, expected)
	}

	// What this contact can do for others is kept only below the gates above, and
	// only where the address shows it holds the contact's keys
	// (recordWhatAContactPublished, which also checks and keeps the log).
	said := whatItPublished{AID: oobiData.AID, BackendType: oobiData.BackendType,
		WitnessKey: oobiData.WitnessKey, EntityType: oobiData.EntityType}

	// Idempotent: if we already know this counterparty, return it without downgrading its tier.
	if existing, err := s.DataStore.GetContact(oobiData.AID); err == nil && existing != nil && existing.AID != "" {
		now, err := s.contactOnceAsked(client, oobiURL, said, oobiData.KEL)
		return now, false, err
	} else if !mayAdd {
		return nil, false, errors.Join(errNoSuchContact, err)
	}

	// Check the key log, from the bytes it was published as where they came with
	// it. Parsed events cannot show that the inception derives this identifier
	// or that anything was signed, and a forged log satisfies what is left.
	kelVerified := false
	currentPublicKey := oobiData.PublicKey
	if s.KeriDriver != nil && len(oobiData.KEL) > 0 {
		validate := func() (*drivers.DriverValidateKELResponse, error) {
			if in, ok := drivers.ValidateKELInputFromRecords(oobiData.AID, oobiData.KEL); ok {
				return s.KeriDriver.ValidateKELBytes(in)
			}
			return s.KeriDriver.ValidateKEL(oobiData.AID, oobiData.KEL)
		}
		if valResult, verr := validate(); verr != nil {
			log.Printf("[identity-agent-core] EnsureKeriContact: KEL validation error for %s: %v", oobiData.AID, verr)
		} else {
			// Verified with no key is not verified — see the same rule in
			// checkContactKEL. Marking the record verified while keeping the key
			// the OOBI supplied would put a caller-chosen key in the one record
			// trusted for deciding who the owner is.
			kelVerified = valResult.KelVerified && valResult.CurrentPublicKey != ""
			if valResult.CurrentPublicKey != "" {
				currentPublicKey = valResult.CurrentPublicKey
			}
			if serr := s.DataStore.SaveContactKEL(store.ContactKELRecord{
				AID:              oobiData.AID,
				KEL:              oobiData.KEL,
				KelVerified:      kelVerified,
				CurrentPublicKey: currentPublicKey,
				EventsValidated:  len(oobiData.KEL),
				ValidationErrors: valResult.ValidationErrors,
				ValidatedAt:      time.Now().UTC().Format(time.RFC3339),
			}); errors.Is(serr, store.ErrLogDoesNotExtend) {
				return nil, false, fmt.Errorf("the key history at %s does not carry on from the one already trusted for %s, so nothing was recorded",
					oobiURL, oobiData.AID)
			}
		}
	}

	alias := oobiData.Alias
	if alias == "" {
		if len(oobiData.AID) >= 12 {
			alias = oobiData.AID[:12] + "..."
		} else {
			alias = oobiData.AID
		}
	}
	jcard := oobiData.JCard
	if jcard == nil {
		jcard = &store.JCard{FullName: alias, XKeriAID: oobiData.AID, XKeriOOBI: oobiURL, XKeriRole: "transactional"}
	}
	// Three states, not two. "unchecked" existed all along and was reported as
	// "verified": on a phone there is no engine to check with, and an address
	// that publishes no history gives nothing to check — neither of which is
	// the same as checking and finding it sound. Saying so was the software
	// asserting a conclusion it had never reached, on the screen where somebody
	// decides whether to trust a stranger.
	status := "unchecked"
	switch {
	case kelVerified:
		status = "verified"
	case s.KeriDriver != nil && len(oobiData.KEL) > 0:
		status = "unverified"
	}

	contact := store.ContactRecord{
		AID:       oobiData.AID,
		Alias:     alias,
		PublicKey: currentPublicKey,
		OobiURL:   oobiURL,
		// Only what was actually established. This used to be true whenever
		// there was no engine to check with, which made "no answer" and "yes"
		// the same value.
		Verified:        kelVerified,
		DiscoveredAt:    time.Now().UTC().Format(time.RFC3339),
		Status:          status,
		ContactSource:   "keri",
		ContactCategory: "transactional", // foundational floor tier; t-handlers may escalate
		IsWitness:       false,
		JCard:           jcard,
		Photo:           aPictureFromAnotherParty(oobiData.Photo, oobiData.AID),
	}

	// Our own identifier with this contact, made once. Two introductions of
	// one peer that race here both reach the one conditional write, and the
	// second is given the row the first kept.
	kept, made, kerr := s.keepContactWithItsIdentifier(contact)
	if kerr != nil {
		return nil, false, fmt.Errorf("save contact: %w", kerr)
	}
	if made {
		if kept.Verified {
			s.notifyBackupEvent(backup.EventContactVerified)
		}
		log.Printf("[identity-agent-core] EnsureKeriContact: established transactional contact %s (AID %s, kel_verified=%v)", alias, oobiData.AID, kelVerified)
	}
	// Asked only now that the contact is saved, so that nothing read before the
	// wait is written after it.
	now, err := s.contactOnceAsked(client, oobiURL, said, oobiData.KEL)
	return now, made && err == nil, err
}

// contactOnceAsked records what the contact said names published at oobiURL
// (recordWhatAContactPublished) and returns that contact as it is held
// afterwards. That waits for the contact's address, and callers save what is
// returned here, so what the owner decided meanwhile has to be in it.
func (s *CoreServer) contactOnceAsked(client *http.Client, oobiURL string, said whatItPublished, kel []map[string]interface{}) (*store.ContactRecord, error) {
	s.recordWhatAContactPublished(client, oobiURL, said, kel)
	now, err := s.DataStore.GetContact(said.AID)
	if err != nil {
		return nil, fmt.Errorf("the contact %s could not be read again: %w", said.AID, err)
	}
	if now == nil {
		return nil, fmt.Errorf("the contact %s was removed while its address was asked, so nothing was recorded", said.AID)
	}
	return now, nil
}

// oobiMayBeLocal is whether an address a peer supplied may be fetched from a
// local address: only if it is the very address of a contact the owner added or
// accepted, so a local test peer the owner set up still works and a stranger
// cannot point this agent at an internal service.
func (s *CoreServer) oobiMayBeLocal(oobiURL, expected string) bool {
	if s.DataStore == nil {
		return false
	}
	if expected != "" {
		c, _ := s.DataStore.GetContact(expected)
		return c != nil && sameOOBIHost(c.OobiURL, oobiURL) && witness.OwnerRecordedLocal(*c, oobiURL)
	}
	contacts, _ := s.DataStore.GetContacts()
	for _, c := range contacts {
		if sameOOBIHost(c.OobiURL, oobiURL) && witness.OwnerRecordedLocal(c, oobiURL) {
			return true
		}
	}
	return false
}

// peerClient is the client for any call to an address a peer or a contact
// supplied: no proxy, no redirect, the address actually dialled is checked, and
// a local address only where it is the address of a contact the owner recorded.
func (s *CoreServer) peerClient(timeout time.Duration, rawURL string) *http.Client {
	return witness.GuardedClient(timeout, s.oobiMayBeLocal(rawURL, ""))
}

func sameOOBIHost(a, b string) bool {
	ua, ea := url.Parse(a)
	ub, eb := url.Parse(b)
	return ea == nil && eb == nil && ua.Host != "" && strings.EqualFold(ua.Host, ub.Host) && ua.Scheme == ub.Scheme
}

// siteClient is the client for a call to an address a stranger's QR code or
// link chose: a site's challenge, callback, introductions and registry, an
// Ask, an invite's redeem address. The owner starts these by scanning, but the
// address is the sender's, so it gets the same guard as any peer address: no
// proxy, no redirect, the address actually dialled is checked.
//
// A local address is reached in two cases, both the owner's own doing and
// neither something a site or a QR code can set: the address is the relay the
// owner configured (IA_RELAY_URL, IA_DEV_RELAY_URL, or the development relay
// on this machine), or the owner has said they are testing against local sites
// with IA_ALLOW_LOCAL_SITES=1 in this agent's own environment.
func siteClient(timeout time.Duration, rawURL string) *http.Client {
	return witness.GuardedClient(timeout, ownerAllowsLocal(rawURL))
}

// ownerAllowsLocal is whether the owner's own settings allow a call to rawURL to
// reach a local address.
func ownerAllowsLocal(rawURL string) bool {
	if os.Getenv("IA_ALLOW_LOCAL_SITES") == "1" {
		return true
	}
	return isOwnerRelayLocal(rawURL, login.OwnerRelayURL())
}

// isOwnerRelayLocal is whether rawURL is at the very scheme, host and port of
// the owner's relay, and that relay is itself written as a local address.
func isOwnerRelayLocal(rawURL, relay string) bool {
	u, err := url.Parse(relay)
	return err == nil && witness.LiteralIsLocal(u.Hostname()) && sameOOBIHost(relay, rawURL)
}

// chosenAddressClient is the client for an address someone else wrote and the
// owner only pasted or received (an OOBI, a schema URL in a credential): the
// guard applies, and a local address is reached only where the owner's own
// settings allow it (ownerAllowsLocal) or it is the address of a contact the
// owner recorded (oobiMayBeLocal).
func (s *CoreServer) chosenAddressClient(timeout time.Duration, rawURL string) *http.Client {
	return witness.GuardedClient(timeout, ownerAllowsLocal(rawURL) || s.oobiMayBeLocal(rawURL, ""))
}

// keepContactWithItsIdentifier saves a contact with our own identifier for
// that relationship: a pairwise identifier of the key derivation contract's
// purpose 1, made from 32 random bytes kept in the contact's row (ADR-089
// Amendment 1). In the order the rule that a draw is never used twice needs:
// the draw is recorded, then the key and its founding are made here (shown to
// nobody, committing to the Ed25519 and ML-DSA-65 keys of generation 1), then
// the row is written with its bytes in one transaction. Nothing of this
// identifier is published here.
//
// A contact that already has an identifier keeps it: the rest of the record
// is saved, and made is false. Its identifier is the one the other party
// knows, and a second founding would leave it signing as nobody.
//
// With no engine to found with (a phone's front end) the contact is saved
// with no identifier of ours, as before.
func (s *CoreServer) keepContactWithItsIdentifier(contact store.ContactRecord) (kept store.ContactRecord, made bool, err error) {
	if held, gerr := s.DataStore.GetContact(contact.AID); gerr == nil && held != nil &&
		(held.RelationshipAID != "" || held.KeyBytes != nil) {
		return s.saveKeepingTheIdentifier(contact)
	}
	if s.KeriDriver == nil {
		if err := s.DataStore.SaveContact(contact); err != nil {
			return contact, false, err
		}
		return contact, true, nil
	}
	rootSeed, rerr := storedRootSeed(s.DataDir)
	if rerr != nil {
		return contact, false, fmt.Errorf("root keystore seed required for a contact's own identifier: %w", rerr)
	}
	drawn, derr := s.drawForAKey(keyderivation.Contact, true)
	if derr != nil {
		return contact, false, derr
	}
	keys, kerr := contractKeysOf(rootSeed, keyderivation.Contact, 0, drawn)
	if kerr != nil {
		return contact, false, fmt.Errorf("make the contact's own key: %w", kerr)
	}
	defer clear(keys.Key)
	icp, ierr := s.KeriDriver.Incept(drivers.InceptionRequest{
		PublicKey:      keys.PublicKey,
		NextPublicKey:  keys.NextPublicKey,
		NextKeyDigests: keys.NextDigests,
		NextThreshold:  "1",
		Name:           contactLogName(contact.AID),
		Sign:           login.FoundingSigner(keys.Key.Seed()),
	})
	if ierr != nil || icp.AID == "" {
		return contact, false, fmt.Errorf("mint relationship inception: %w", ierr)
	}
	contact.RelationshipAID, contact.RelationshipIndex = icp.AID, 0
	contact.KeyScheme, contact.KeyBytes = 1, drawn
	switch gerr := s.DataStore.GiveContactItsKey(contact); {
	case errors.Is(gerr, store.ErrContactHasAKey):
		contact.RelationshipAID, contact.KeyScheme, contact.KeyBytes = "", 0, nil
		return s.saveKeepingTheIdentifier(contact)
	case gerr != nil:
		return contact, false, gerr
	}
	log.Printf("[identity-agent-core] CONTACT: our own identifier %s made for %s", icp.AID, contact.AID)
	return contact, true, nil
}

// saveKeepingTheIdentifier saves the rest of a contact that already has an
// identifier of ours, which the save leaves as it is, and returns the row.
func (s *CoreServer) saveKeepingTheIdentifier(contact store.ContactRecord) (store.ContactRecord, bool, error) {
	contact.RelationshipAID, contact.KeyScheme, contact.KeyBytes = "", 0, nil
	if err := s.DataStore.SaveContact(contact); err != nil {
		return contact, false, err
	}
	held, err := s.DataStore.GetContact(contact.AID)
	if err != nil || held == nil {
		return contact, false, fmt.Errorf("the contact was saved and cannot be read back: %v", err)
	}
	return *held, false, nil
}

// contactSigningSeed re-derives the seed of our own identifier's key with a
// contact: purpose 1 of the key derivation contract from the row's 32 bytes
// (scheme 1). Generation 0, the founding key.
func contactSigningSeed(root []byte, c store.ContactRecord) ([]byte, error) {
	if err := keyderivation.CheckScheme(c.KeyScheme); err != nil {
		return nil, fmt.Errorf("our identifier with %s is refused: %w", c.AID, err)
	}
	key, err := keyderivation.Ed25519Key(root, keyderivation.Contact, 0, c.KeyBytes, 0)
	if err != nil {
		return nil, fmt.Errorf("make our key with %s: %w", c.AID, err)
	}
	defer clear(key)
	return append([]byte(nil), key.Seed()...), nil
}
