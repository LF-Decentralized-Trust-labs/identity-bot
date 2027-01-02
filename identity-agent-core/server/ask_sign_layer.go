package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"identity-agent-core/drivers"
	"identity-agent-core/store"
	"identity-agent-core/witness"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode"

	"identity-agent-core/keyderivation"
	"identity-agent-core/login"
	"identity-agent-core/secureenclave"
)

// Base-layer signing. Every IA-originated Ask is signed with a PAIRWISE key (HD-derived from
// the root seed, Go-native — the same mechanism the login assertion uses), not the root key.
// The signer's key is published so the scanner can verify; root anchoring, when actually
// needed, is a separate credential concern, not part of every transaction.

// mintPairwise makes a fresh pairwise identifier for one use (purpose 1, from
// 32 random bytes), registers its key so /public/{aid}/did.json resolves, and
// returns its AID, OOBI, and the seed of its key. Nothing is kept from which
// the key could be made again: the draw's digest is recorded, the bytes are
// not, so the identifier signs what its caller signs now and never again.
func (s *CoreServer) mintPairwise(name string) (aid, oobi string, seed []byte, err error) {
	aid, oobi, key, err := s.foundPairwise(pairwiseMint{name: name, purpose: keyderivation.Contact})
	if err != nil {
		return "", "", nil, err
	}
	seed = append([]byte(nil), key.Seed()...)
	clear(key)
	return aid, oobi, seed, nil
}

// pairwiseMint says how a pairwise identifier's key is made and what is kept
// of it.
type pairwiseMint struct {
	// name is what the engine files the identifier under.
	name string
	// purpose, instance and context are the key derivation contract's
	// (package keyderivation). A nil context is drawn: 32 random bytes,
	// recorded in the table of draws before any key is made from them.
	purpose  keyderivation.Purpose
	instance uint32
	context  []byte
	// needsWitness refuses the identifier where no witness can be named (and
	// then nothing is kept) or none of those named receipts its founding (and
	// then forget takes back what keep wrote: the identifier is never handed
	// out, and its draw stays recorded, so its bytes are never drawn again).
	needsWitness bool
	// keep writes what the caller keeps of the identifier, its context
	// included, before anything made from its key leaves this process. A
	// failure stops the mint there. Nil keeps nothing: a one-use identifier.
	keep func(aid string, context []byte) error
	// forget takes back what keep wrote, where the mint fails after it.
	forget func(aid string)
}

// errNoWitnessForThisIdentifier is that an identifier that must be witnessed
// could not be: no witness could be named, or none receipted its founding.
var errNoWitnessForThisIdentifier = errors.New("owner_identity_needs_a_witness: an owner identity is founded " +
	"only with a witness that receipts it, and none could be named or none receipted; it is not handed out")

// keepAFounding is keepAnEntryOf for the founding of an identifier other than the
// identity held here. One made from bytes that were not drawn now, a relay
// enrolment's, is founded while a recovery may still be put back too: the root
// seed and the relay's address make the same key again after any later recovery
// (and the same identifier, where the same witnesses are named), and without it
// nobody could reach this device meanwhile.
func (s *CoreServer) keepAFounding(drawnNow bool, record func() error) error {
	if drawnNow {
		return s.recoveryService().KeepInAnotherLog(record)
	}
	return s.recoveryService().KeepAKeyChange(record)
}

// foundPairwise makes a pairwise identifier by the key derivation contract and
// founds it, in the order the rule that a draw is never used twice needs
// (ADR-089 Amendment 1):
//
//  1. the draw, recorded before anything is made from it (drawForAKey);
//  2. the keys and the founding event, made here and shown to nobody, the
//     event committing to the Ed25519 and the ML-DSA-65 keys of generation 1;
//  3. what the caller keeps (keep), written before anything leaves;
//  4. only then is the identifier published, its event written down and sent
//     to the witnesses it names.
//
// A failure at 1 to 3 leaves nothing anybody was shown. A failure at 3 leaves
// only a recorded digest, which costs nothing: those bytes are refused again.
func (s *CoreServer) foundPairwise(m pairwiseMint) (aid, oobi string, key ed25519.PrivateKey, err error) {
	// A person's device makes no key before its identity is recorded, other
	// than its founding's own: until then nothing is made from its seed that
	// anybody could be given.
	if s.isAPersonsDevice() && s.unclaimed() {
		return "", "", nil, errNoIdentityYetOnAPersonsDevice
	}
	// Read, never made (storedRootSeed).
	rootSeed, rerr := storedRootSeed(s.DataDir)
	if rerr != nil {
		return "", "", nil, rerr
	}
	if s.KeriDriver == nil {
		return "", "", nil, fmt.Errorf("keri driver required to mint pairwise AID")
	}
	// Asked before anything is drawn, and again as the founding is kept.
	drawnNow := m.context == nil
	if err := s.keepAFounding(drawnNow, func() error { return nil }); err != nil {
		return "", "", nil, err
	}
	drawn := m.context
	if drawn == nil {
		if drawn, err = s.drawForAKey(m.purpose, true); err != nil {
			return "", "", nil, err
		}
	}
	keys, kerr := contractKeysOf(rootSeed, m.purpose, m.instance, drawn)
	if kerr != nil {
		return "", "", nil, fmt.Errorf("make the pairwise identifier's keys: %w", kerr)
	}
	// One name per key: the engine files each identifier under its own, so
	// GetKel resolves this exact one.
	nameHash := sha256.Sum256(append([]byte(keys.PublicKey), 0))
	uniqueName := fmt.Sprintf("%s-%x", m.name, nameHash[:8])

	// Designate a witness, which until now no pairwise identity had.
	//
	// ADR-031 already says a pairwise AID with no commercial contacts takes
	// exactly one bootstrap witness. Nothing implemented it, so every pairwise
	// identity was founded unwitnessed — and an unwitnessed log can be
	// presented with a rotation withheld, which is precisely the hole a machine
	// checking a claim cannot see.
	//
	// Witnesses are designated in the inception event, so this is the ONE
	// moment it is possible without a rotation. It is also why the identifier
	// cannot be the bucketing input: the AID is a digest of the event that
	// names the witnesses, so it does not exist yet. The public key is stable,
	// unique to this identity and already derived, and oneBootstrapFor is
	// explicitly a spread rather than a security property — so the key is what
	// is bucketed on.
	var witnesses []string
	var toad int
	if s.WitnessService != nil {
		// Choosing witnesses asks each candidate whether it is the service it
		// is pinned to, over the network. If a restore replaced this
		// machine's own seed meanwhile, the keys above are from a seed no
		// longer stored, and nothing is made from them.
		var werr error
		if witnesses, toad, werr = s.WitnessService.WitnessesForNewIdentity(witness.AidKindPairwise, keys.PublicKey); werr != nil {
			return "", "", nil, werr
		}
		if now, lerr := secureenclave.LoadRootSeed(s.DataDir); lerr != nil || !bytes.Equal(now, rootSeed) {
			return "", "", nil, fmt.Errorf("this Identity Agent's root seed changed while a pairwise " +
				"identifier was being made from it, so none was made; ask again")
		}
	}
	if len(witnesses) == 0 {
		if m.needsWitness {
			return "", "", nil, fmt.Errorf("%w (no witness could be named)", errNoWitnessForThisIdentifier)
		}
		// An honest answer, not a failure: with no reachable witness whose
		// key is known, naming one would put an unverifiable observer into
		// an event that can never be amended.
		log.Printf("[pairwise] no designatable witness for %s — this identity is "+
			"founded unwitnessed, so nothing can corroborate its history", m.name)
	}

	icp, ierr := s.KeriDriver.Incept(drivers.InceptionRequest{
		PublicKey:      keys.PublicKey,
		NextPublicKey:  keys.NextPublicKey,
		NextKeyDigests: keys.NextDigests,
		NextThreshold:  "1",
		Name:           uniqueName,
		Witnesses:      witnesses,
		Toad:           toad,
		Sign:           login.FoundingSigner(keys.Key.Seed()),
	})
	if ierr != nil || icp.AID == "" {
		return "", "", nil, fmt.Errorf("mint pairwise inception: %w", ierr)
	}
	raw, derr := base64.StdEncoding.DecodeString(icp.RawBytesB64)
	if derr != nil || len(raw) == 0 {
		return "", "", nil, fmt.Errorf("the pairwise founding came back without its bytes")
	}
	sig, serr := login.SignString(string(raw), keys.Key.Seed())
	if serr != nil {
		return "", "", nil, fmt.Errorf("sign the pairwise founding: %w", serr)
	}

	// What the caller keeps, before anything leaves, and taken back if the
	// mint fails after it: an identifier never handed out is not kept.
	if m.keep != nil {
		if kerr := m.keep(icp.AID, drawn); kerr != nil {
			return "", "", nil, kerr
		}
		if m.forget != nil {
			defer func() {
				if err != nil {
					m.forget(icp.AID)
				}
			}()
		}
	}

	// Publish the key (did.json, for did:webs resolvers) and the KEL (OOBI, which is what a
	// verifier takes the key from, and how a peer resolves this pairwise AID as a contact).
	pub := keys.Key.Public().(ed25519.PublicKey)
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)
	// An owner identity's KEL is served from the store, where it is written below.
	var mintedKEL []map[string]interface{}
	if m.purpose != keyderivation.MachineOwner {
		if kel, kerr := s.KeriDriver.GetKel(uniqueName); kerr == nil {
			mintedKEL = kel.KEL
		}
	}
	// Kept in this profile's own data directory too, so a restart of the core
	// (a phone's OS ends it in the background) still answers for it.
	s.rememberMintedPairwise(icp.AID, pubB64, mintedKEL)

	// Write the inception down, signed, with the bytes it was signed over.
	//
	// A pairwise identity has to be able to PROVE it is itself, not merely
	// assert it. Pairing a computer is the case that forced this: the machine
	// checks a claim against this identity's key log before it will answer to
	// anybody, and a log with no signature over canonical bytes establishes
	// nothing — it is a document the claimant could have written.
	body, _ := json.Marshal(icp.InceptionEvent)
	founding := store.EventRecord{
		AID:            icp.AID,
		SequenceNumber: 0,
		EventType:      "icp",
		EventJSON:      string(body),
		PublicKey:      keys.PublicKey,
		RawBytesB64:    icp.RawBytesB64,
		CesrSignature:  sig,
	}
	if werr := s.keepAFounding(drawnNow, func() error { return s.DataStore.SaveEvent(founding) }); werr != nil {
		if m.needsWitness || refusedForARecovery(werr) {
			return "", "", nil, fmt.Errorf("the identifier's key log was not written down: %w", werr)
		}
		log.Printf("[pairwise] %s minted, but its key log was not written down (%v) — "+
			"it will be unable to prove itself to anything that checks", icp.AID, werr)
	}

	// Send it to the witnesses it just designated, so somebody other than us
	// has seen this history.
	//
	// Designating a witness and never telling it anything would be worse than
	// designating none: the event would advertise corroboration that does not
	// exist, and a verifier that went looking would find nothing rather than a
	// contradiction. To exactly the witnesses the event names.
	if s.WitnessService != nil && len(witnesses) > 0 {
		aid, named := icp.AID, witnesses
		if m.needsWitness {
			// An identifier that must be witnessed is handed out only once a
			// witness holds its founding: naming a witness that never saw it
			// would pass the rule with no witness at all.
			ctx, cancel := context.WithTimeout(context.Background(), ownerIdentityReceiptWait.get())
			defer cancel()
			if berr := s.WitnessService.BroadcastToDesignated(ctx, aid, raw, []string{sig}, named, toad); berr != nil {
				return "", "", nil, fmt.Errorf("%w (%v)", errNoWitnessForThisIdentifier, berr)
			}
			events := []witness.SignedEvent{{RawBytesB64: icp.RawBytesB64, CesrSignature: sig}}
			if held, settled := s.WitnessService.HeldThrough(ctx, aid, events, named, toad); !held {
				why := "no witness holds it"
				if !settled {
					why = "no witness had answered in time"
				}
				return "", "", nil, fmt.Errorf("%w (%s)", errNoWitnessForThisIdentifier, why)
			}
		} else {
			// In the background because a witness that is slow or down must
			// not hold up minting an identity. The receipts are stored as they
			// arrive; an identity whose receipts have not landed yet is
			// correctly reported as uncorroborated rather than as invalid.
			s.inBackground(func(ctx context.Context) {
				ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
				defer cancel()
				if berr := s.WitnessService.BroadcastToDesignated(ctx, aid, raw, []string{sig}, named, toad); berr != nil {
					log.Printf("[pairwise] %s designated witnesses but its inception was not "+
						"accepted by them (%v) — its history is uncorroborated until it is", aid, berr)
				}
			})
		}
	}

	publicURL := s.EndpointService.CurrentURL()
	oobi = fmt.Sprintf("%s/public/oobi/%s", publicURL, icp.AID)
	return icp.AID, oobi, keys.Key, nil
}

// ownerIdentityReceiptWait is how long a mint that needs a witness waits for
// one to hold its founding.
var ownerIdentityReceiptWait = settingOf(20 * time.Second)

// storedRootSeed reads this device's root seed. It never makes one.
//
// A root seed reaches a device by one of three acts and nothing else
// (secureenclave, "a root seed comes by three acts"): a person's seed arrives
// on a person's device, a machine that waits to be owned makes its own the
// first time it starts, and an owner-approved restore replaces that machine's
// seed. So everything that needs a key reads the seed here, and where none is
// stored it answers secureenclave.ErrNoRootSeed, which a route carries to its
// caller as the code no_root_seed.
func storedRootSeed(dataDir string) ([]byte, error) {
	return secureenclave.LoadRootSeed(dataDir)
}

// errNoIdentityYetOnAPersonsDevice refuses a pairwise identifier asked of a
// person's device that holds no identity yet.
var errNoIdentityYetOnAPersonsDevice = errors.New("this device holds no identity yet, and makes no " +
	"identifier of its own before it does")

// signAsk is unsigned, an Ask's JSON, signed with seed: its exact bytes with
// the "sig" field added. Every Ask this core makes and answers for is signed
// this way, by the key the Ask's signer_oobi names.
func signAsk(unsigned, seed []byte) ([]byte, error) {
	sig, err := login.SignAsk(unsigned, seed)
	if err != nil {
		return nil, err
	}
	return injectSig(unsigned, sig)
}

// whereAnAskIsFrom says of an Ask that names the Identity Agent agent, with
// its key log at agentOOBI, signed by the key signerOOBI's log puts in force
// and served from base:
//   - served: whether it was served from where that key log is, at the very
//     address the Ask was served under, path and all, so a genuine Ask served
//     again from somewhere else (another tenant of a shared relay host, say)
//     collects nothing;
//   - signed: whether it is signed by that Identity Agent's own key. The scan
//     layer checked the Ask's signature against the key signerOOBI's log puts
//     in force, so signerOOBI must be agentOOBI.
func whereAnAskIsFrom(base, agent, agentOOBI, signerOOBI string) (served, signed bool) {
	served = sameOOBIHost(base, agentOOBI) &&
		strings.TrimRight(agentOOBI, "/") == strings.TrimRight(base, "/")+"/public/oobi/"+agent
	signed = strings.TrimRight(signerOOBI, "/") == strings.TrimRight(agentOOBI, "/")
	return served, signed
}

// whereAnOwnersDeviceAnswers is the public address an Ask from this Identity
// Agent names for the owner's device to fetch it from and answer at: the
// endpoint it has been given, or else the address the request asking for the
// Ask came by; "" when it has neither.
func (s *CoreServer) whereAnOwnersDeviceAnswers(r *http.Request) string {
	publicURL := ""
	if s.EndpointService != nil {
		publicURL = s.EndpointService.CurrentURL()
	}
	if publicURL == "" {
		publicURL = s.getPublicURL(r)
	}
	return strings.TrimRight(publicURL, "/")
}

// injectSig adds a "sig" field to an Ask JSON object.
func injectSig(askBytes []byte, sig string) ([]byte, error) {
	var m map[string]interface{}
	if err := json.Unmarshal(askBytes, &m); err != nil {
		return nil, err
	}
	m["sig"] = sig
	return json.Marshal(m)
}

// askAuth says how an Ask of a given action establishes who is asking.
type askAuth int

const (
	// authBaseSignature — the Ask carries `sig` + `signer_oobi` and this layer
	// verifies it. The default, deliberately: an action that says nothing about
	// how it is authenticated is required to be signed.
	authBaseSignature askAuth = iota
	// authSelfVerifying — the handler establishes the asker itself, with a
	// stronger check than this one. Login does: it verifies the challenge
	// signature against the key the site's own address publishes, and where an
	// anchor is claimed it requires a delegated inception naming it. A
	// computer asking to act for an identity (act_for_identity) does: it is
	// named by its key and publishes no key log, so its signature over the
	// offer is checked against the key its identifier is.
	authSelfVerifying
)

// AskAuthenticator is implemented by handlers that verify the asker themselves.
// Not implementing it means the Ask must be signed.
type AskAuthenticator interface{ AskAuth() askAuth }

// verifyAskSignature establishes who is asking, before anything is shown to a
// person or acted on.
//
// This used to return nil when either `sig` or `signer_oobi` was absent — so an
// Ask carrying neither was accepted unverified, on the strength of the address
// it was fetched from. That is most of the way to no authentication at all: the
// signature is what ties the request to an identity rather than to whoever
// controls a URL, and the actions that skipped it included the invitation that
// decides who owns an organisation.
//
// Now every action declares how it is authenticated and anything that does not
// verify is refused. Adding a new action therefore means signing it, or saying
// in code why it does not need to be — never leaving it out.
func (s *CoreServer) verifyAskSignature(askBytes []byte) error {
	// One reading of the Ask, for every reader of it (anAskReadsOneWay).
	if err := anAskReadsOneWay(askBytes); err != nil {
		return err
	}
	t, terr := askActionType(askBytes)
	if terr != nil {
		return fmt.Errorf("this request does not say what it is asking for")
	}
	h, known := lookupAsk(t)
	if !known {
		// An unknown action cannot state how it authenticates itself, so there
		// is no way to decide whether this one did.
		return fmt.Errorf("this agent does not know action %d, so it cannot tell whether it is genuine", t)
	}
	if a, ok := h.(AskAuthenticator); ok && a.AskAuth() == authSelfVerifying {
		return nil
	}

	sig := jsonStringField(askBytes, "sig")
	signerOOBI := jsonStringField(askBytes, "signer_oobi")
	if sig == "" || signerOOBI == "" {
		return fmt.Errorf("this %s request is not signed, so nothing establishes who is asking", h.Action())
	}
	pub, err := s.resolveSignerKey(signerOOBI)
	if err != nil {
		return fmt.Errorf("resolve signer key: %w", err)
	}
	ok, err := login.VerifyAsk(askBytes, sig, pub)
	if err != nil || !ok {
		return fmt.Errorf("invalid Ask signature")
	}
	return nil
}

// resolveSignerKey is the signer's current Ed25519 key, from the key log at the
// signer's OOBI, which must validate and derive the identifier the OOBI names
// (login.KeyFromOOBI). The same check the login resolvers use.
func (s *CoreServer) resolveSignerKey(signerOOBI string) ([]byte, error) {
	aid := strings.TrimRight(signerOOBI, "/")
	if i := strings.LastIndex(aid, "/"); i >= 0 {
		aid = aid[i+1:]
	}
	// key log not taken in: whose signature this one request carries; nothing of the log is kept, and whoever becomes a contact by it is checked then.
	return login.KeyFromOOBI(s.peerClient(15*time.Second, signerOOBI), signerOOBI, aid)
}

// anAskReadsOneWay refuses an Ask that two readers could read differently: an
// object that gives a key twice, or two keys that differ only in case.
//
// An Ask is read more than once: this layer reads signer_oobi and what was
// signed as a map, which keeps keys exactly, and each action reads its fields
// into a struct, which matches a key whatever its case and keeps the last. An
// Ask with one spelling of each key reads the same to both, so what an action
// acts on is what the signature was checked over. Every object in the Ask is
// held to it.
func anAskReadsOneWay(askBytes []byte) error {
	dec := json.NewDecoder(bytes.NewReader(askBytes))
	if err := eachObjectNamesAKeyOnce(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("this request is more than one document, so it is refused")
	}
	return nil
}

// eachObjectNamesAKeyOnce reads one JSON value from dec and refuses an object,
// at any depth, that names a key twice or in two cases.
func eachObjectNamesAKeyOnce(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("this request is not readable")
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("this request is not readable")
			}
			key, _ := keyTok.(string)
			folded := strings.Map(smallestOfItsCase, key)
			if seen[folded] {
				return fmt.Errorf("this request gives %q more than once, so it is refused", folded)
			}
			seen[folded] = true
			if err := eachObjectNamesAKeyOnce(dec); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := eachObjectNamesAKeyOnce(dec); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("this request is not readable")
	}
	if _, err := dec.Token(); err != nil { // the closing bracket
		return fmt.Errorf("this request is not readable")
	}
	return nil
}

// smallestOfItsCase is the least of the letters that differ from r only in
// case, by Unicode's simple folding: the folding a struct's field is matched
// to a key by, so two keys a struct would take for one are one here too (the
// long s and the Kelvin sign with s and k, as well as capitals).
func smallestOfItsCase(r rune) rune {
	for {
		next := unicode.SimpleFold(r)
		if next <= r {
			return next
		}
		r = next
	}
}
