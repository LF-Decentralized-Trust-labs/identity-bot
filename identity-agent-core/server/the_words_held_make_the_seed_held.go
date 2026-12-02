package server

import (
	"crypto/subtle"
	"errors"
	"identity-agent-core/recovery"
	"log"
	"net/http"

	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/secureenclave"
)

// The recovery words a person's device holds make the root seed it holds.
//
// A root seed that makes its identity's key proves the seed, and not the
// words a person was shown and wrote down. A front end that showed one phrase
// and handed over the seed of another would found an identity its person can
// never recover. While this Identity Agent holds the words (a front end puts
// them here until its person has confirmed they are written down), it can
// tell: the seed it is handed is the one those words make, or the handover is
// refused. And the other way round: where a seed is stored, the words it is
// asked to hold are the ones that make it.
//
// It is a check of two things the same front end sent, so it catches a
// mistake and not a front end that means to deceive, which could send
// matching words and show its person others.

// bip39SeedBytes is the length of the seed a BIP39 recovery phrase makes.
const bip39SeedBytes = 64

// wordsAndSeedOneAtATime takes the one lock under which a person's seed or
// words are compared with the other and stored, and returns its release. Each
// check reads the other thing and then stores its own, so without it a seed
// and words that do not make it, sent at the same moment, could each pass its
// check before the other was stored and both be kept. A restore that stores a
// person's seed takes the same lock (secureenclave.WordsAndSeedOneAtATime),
// and a founding refuses words held that do not make the stored seed
// whatever order they came in (refuseAFoundingTheWordsHeldDoNotMake).
func (s *CoreServer) wordsAndSeedOneAtATime() func() {
	return secureenclave.WordsAndSeedOneAtATime()
}

// betweenTheWordsCheckAndTheStore is nil in a running core. A test sets it to
// hold a request between its check and its store while it sends another.
var betweenTheWordsCheckAndTheStore func()

// theWordsDoNotMakeTheSeedCode is the stable code of both refusals.
const theWordsDoNotMakeTheSeedCode = recovery.CodeTheWordsHeldDoNotMakeThisSeed

// refuseASeedTheHeldWordsDoNotMake answers the refusal, and reports true,
// where this Identity Agent holds recovery words that do not make seed. Where
// it holds none there is nothing to compare, and the handover goes on.
func (s *CoreServer) refuseASeedTheHeldWordsDoNotMake(w http.ResponseWriter, seed []byte) bool {
	phrase, err := secureenclave.LoadRecoveryPhrase(s.DataDir)
	switch {
	case err == nil:
	case errors.Is(err, secureenclave.ErrNoRecoveryPhrase):
		return false
	case secureenclave.IsRootSeedRefusal(err):
		writeRootSeedRefused(w, err.Error())
		return true
	default:
		// Words are held and could not be read, so the seed cannot be
		// compared with them. It is not stored unchecked.
		log.Printf("[identity-agent-core] the recovery words held here could not be read to check a root seed against them: %v", err)
		jsonError(w, "the recovery words held on this Identity Agent could not be read just now, so the root seed was not checked against them and not stored: try again", http.StatusServiceUnavailable)
		return true
	}
	defer clear(phrase)
	if theseWordsMake(phrase, seed) {
		return false
	}
	log.Printf("[identity-agent-core] refusing a root seed: the recovery words held here do not make it")
	jsonreply.Write(w, http.StatusConflict, ErrorResponse{
		Error: "The recovery words held here do not make this root seed",
		Details: "this Identity Agent holds recovery words, and the root seed it was handed is not the one they make, " +
			"so the seed was not stored: the identity it founded could not be recovered with the words its person was shown",
		Code: theWordsDoNotMakeTheSeedCode})
	return true
}

// refuseWordsThatDoNotMakeTheSeedHeld answers the refusal, and reports true,
// where this is a person's device that holds a root seed and phrase does not
// make it. Where no seed is stored there is nothing to compare.
func (s *CoreServer) refuseWordsThatDoNotMakeTheSeedHeld(w http.ResponseWriter, phrase []byte) bool {
	if s.deviceKind() != devicekind.PersonsDevice {
		return false
	}
	seed, err := secureenclave.LoadRootSeed(s.DataDir)
	switch {
	case err == nil:
	case isNoRootSeed(err):
		return false
	case secureenclave.IsRootSeedRefusal(err):
		writeRootSeedRefused(w, err.Error())
		return true
	default:
		log.Printf("[identity-agent-core] the root seed stored here could not be read to check recovery words against it: %v", err)
		jsonError(w, "the root seed stored on this Identity Agent could not be read just now, so the recovery words were not checked against it and not held: try again", http.StatusServiceUnavailable)
		return true
	}
	defer clear(seed)
	if theseWordsMake(phrase, seed) {
		return false
	}
	log.Printf("[identity-agent-core] refusing to hold recovery words: they do not make the root seed stored here")
	jsonreply.Write(w, http.StatusConflict, ErrorResponse{
		Error: "These recovery words do not make the root seed stored here",
		Details: "this Identity Agent holds a root seed, and these are not the words that make it, so they were not " +
			"held: its person would be shown words that cannot recover their identity",
		Code: theWordsDoNotMakeTheSeedCode})
	return true
}

// theseWordsMake reports whether phrase is a recovery phrase whose BIP39 seed
// is seed.
func theseWordsMake(phrase, seed []byte) bool {
	made, err := backup.MnemonicToBIP39Seed(string(phrase), "")
	if err != nil {
		return false
	}
	defer clear(made)
	return subtle.ConstantTimeCompare(made, seed) == 1
}
