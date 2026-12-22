package witness

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	keri "github.com/grapeid/keri-go"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/witnessproto"
)

// WitnessCopy is one designated witness's copy of an identity's key log, read
// the way Corroborate reads it (askWitness), for a caller that has to take the
// witnessed log rather than only check a presented one against it: a recovery,
// which installs the history its witnesses hold (ADR-061 section 10).
type WitnessCopy struct {
	// Key is the designated witness key, and URL the address that answered.
	Key, URL string
	// Unlocated is that no address is known for the key: the witness was not
	// found, which is not the same as found and not reached.
	Unlocated bool
	// Err is why the witness gave no answer, when it gave none.
	Err string
	// State is the witness's signed key state notice.
	State witnessproto.KeyState
	// Log is the copy the witness serves. It is unsigned as served; a caller
	// verifies it (VerifySignedLog) before believing any of it.
	Log []map[string]interface{}
	// Conflicting is what the witness kept as evidence of duplicity, as served.
	Conflicting []map[string]interface{}
	// Fresh is that the witness, asked at URL with a nonce made for the
	// question, signed that its newest event is the one State names. Only
	// ReadFreshWitnessCopies asks.
	Fresh bool
}

// ReadWitnessCopies asks each of keys, at once and under one deadline, for its
// copy of ownerAID's log, presenting the log the caller holds so the read is
// answered (FetchReplica). A copy is returned for every key, in order.
func ReadWitnessCopies(client *http.Client, pool []BootstrapWitness, ownerAID string, presented []map[string]interface{}, keys []string) []WitnessCopy {
	return readWitnessCopies(client, pool, ownerAID, presented, keys, false)
}

// ReadFreshWitnessCopies is ReadWitnessCopies that also asks each witness, at
// the address that answered, for its tip over a nonce made for the question,
// and marks the copy Fresh where the witness signed that its newest event is
// the one its notice states. Where more than one address is claimed for a
// witness, only an answer so confirmed is taken. A notice passed on by
// somebody else, from a time the witness held less, is not confirmed.
func ReadFreshWitnessCopies(client *http.Client, pool []BootstrapWitness, ownerAID string, presented []map[string]interface{}, keys []string) []WitnessCopy {
	return readWitnessCopies(client, pool, ownerAID, presented, keys, true)
}

func readWitnessCopies(client *http.Client, pool []BootstrapWitness, ownerAID string, presented []map[string]interface{}, keys []string, fresh askedFresh) []WitnessCopy {
	out := make([]WitnessCopy, len(keys))
	ctx, cancel := context.WithTimeout(context.Background(), corroborationDeadline)
	defer cancel()
	var wg sync.WaitGroup
	for i, key := range keys {
		out[i].Key = key
		if i >= maxWitnessesAsked {
			out[i].Err = "more witnesses than are asked at once"
			continue
		}
		wg.Add(1)
		go func(i int, key string) {
			defer wg.Done()
			a := askWitness(ctx, client, pool, key, ownerAID, presented, time.Now(), fresh)
			if a.err != nil {
				out[i].Err = a.err.Error()
				out[i].Unlocated = errors.Is(a.err, errNoAddressKnown)
				return
			}
			out[i].URL, out[i].State, out[i].Log, out[i].Conflicting, out[i].Fresh = a.base, a.state, a.replica, a.conflicting, a.fresh
		}(i, key)
	}
	wg.Wait()
	return out
}

// VerifySignedLog checks records as a signed key log of ownerAID: every event's
// bytes, its signatures under the keys in force, and the chain, as Corroborate
// checks a presented log. It says why when they are not one.
func VerifySignedLog(ownerAID string, records []map[string]interface{}) (*keri.SignedKELResult, string) {
	return signedKeyLog(ownerAID, records)
}

// SignedRival is the first of conflicting that is a validly signed event at a
// place of presented other than the one presented holds there, or nil.
func SignedRival(presented, conflicting []map[string]interface{}) map[string]interface{} {
	for _, rec := range conflicting {
		if n, _ := SignedRivals(presented, []map[string]interface{}{rec}); n > 0 {
			return rec
		}
	}
	return nil
}

// EventDigestOf is the event identifier of a record, read from its bytes where
// it carries them.
func EventDigestOf(rec map[string]interface{}) string { return eventDigestOf(rec) }
