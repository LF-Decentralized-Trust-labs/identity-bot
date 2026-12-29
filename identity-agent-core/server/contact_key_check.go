package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"identity-agent-core/internal/boundedread"
	"identity-agent-core/store"
	"identity-agent-core/watcher"
)

// Checking a counterparty's key history at the moment it is relied on.
//
// It used to be checked once, when two agents first met, and never again —
// EnsureKeriContact returns early for anyone it already knows. A key event log
// is append-only and grows: people rotate keys, events accumulate, and none of
// it was looked at a second time. So an agent kept authenticating against a
// snapshot, which means a legitimate rotation was invisible to it and so was an
// illegitimate one.
//
// That mattered more once exchanges began authenticating against the recorded
// key, because it made a stale snapshot load-bearing.
//
// So the check happens when the key is used. What it establishes is narrow and
// worth stating plainly: that this key history is internally consistent, every
// event signed, and the identifier genuinely derived from its own inception.
// It says nothing about who anybody is. It is the floor that makes a claim
// about an identity worth evaluating at all, not evidence for the claim.

// kelCheck is what checking a counterparty's key history concluded.
type kelCheck string

const (
	// kelVerifiedNow — checked here, just now, and it holds.
	kelVerifiedNow kelCheck = "verified"
	// kelFailed — checked, and something is wrong. Refuse.
	kelFailed kelCheck = "failed"
	// kelUnchecked — could not be checked on this device. Not the same as
	// passing, and it must never be reported as though it were: on a phone
	// there is no engine to check with, so an agent that treated silence as
	// success would be claiming an answer it never obtained.
	kelUnchecked kelCheck = "unchecked"
)

// kelCheckCache keeps a recent result so that using a contact several times in
// a row does not re-fetch their log each time. Short, because the point is
// freshness — long enough to cover one interaction, not long enough to make
// this the old behaviour under a new name.
// (held per core: see pairwise_registry.go)

const kelCheckFreshness = 5 * time.Minute

type kelCheckResult struct {
	State     kelCheck
	Key       string
	Reason    string
	CheckedAt time.Time
	// Witnessed reports whether every event in the log carried receipts from
	// the threshold of witnesses the identity designated.
	//
	// Carried separately from State because it answers a different question.
	// State says the log is sound and signed by its controller; this says
	// somebody other than the controller stood behind it, which is the only
	// thing that makes a SECOND, conflicting log detectable. A caller reading a
	// current key can proceed without it; a caller about to accept a change to
	// what an identity commits to cannot, because the whole risk there is being
	// shown an old or forked history by whoever served it.
	Witnessed bool
	// WitnessThreshold is how many receipts the identity asked for. Zero means
	// it designated nobody, so it can never be witnessed — which is a different
	// situation from falling short, and the two must not be conflated.
	WitnessThreshold int
	// stopped is a failure that ends when an alert is settled or a store can be
	// read again, not when their log changes. It is not kept for the next use.
	stopped bool
}

// contactKeyForUse re-checks a contact's key history and returns the key that
// should be relied on now.
//
// The key comes back from the check rather than from the stored record on
// purpose: if they have rotated, the current key is the one their log now ends
// with, and returning the stored one would authenticate against a key they have
// retired.
func (s *CoreServer) contactKeyForUse(aid string) kelCheckResult {
	if hit, ok := s.cachedKelCheck(aid); ok && time.Since(hit.CheckedAt) < kelCheckFreshness {
		return hit
	}

	result := s.checkContactKEL(aid)

	if !result.stopped {
		s.cacheKelCheck(aid, result)
	}
	return result
}

func (s *CoreServer) checkContactKEL(aid string) kelCheckResult {
	now := time.Now().UTC()
	stored, err := s.DataStore.GetContact(aid)
	if err != nil || stored == nil {
		return kelCheckResult{State: kelUnchecked, Reason: "no record of this identity", CheckedAt: now}
	}

	// No engine on this device — a phone. Report that honestly rather than
	// falling back to the recorded key and calling it checked.
	if s.KeriDriver == nil {
		return kelCheckResult{
			State: kelUnchecked, Key: stored.PublicKey,
			Reason: "this device has no key engine, so nothing was checked here", CheckedAt: now,
		}
	}
	if stored.OobiURL == "" {
		return kelCheckResult{
			State: kelUnchecked, Key: stored.PublicKey,
			Reason: "no address on file to fetch their key history from", CheckedAt: now,
		}
	}

	events, ferr := s.fetchKELFromOOBI(stored.OobiURL)
	if ferr != nil {
		// Unreachable is not the same as wrong. Refusing outright would make
		// any counterparty's outage look like an attack, so this is reported as
		// unchecked and the caller decides what that is worth.
		return kelCheckResult{
			State: kelUnchecked, Key: stored.PublicKey,
			Reason: fmt.Sprintf("could not fetch their key history: %v", ferr), CheckedAt: now,
		}
	}
	if len(events) == 0 {
		return kelCheckResult{
			State: kelUnchecked, Key: stored.PublicKey,
			Reason: "their address published no key history", CheckedAt: now,
		}
	}

	// Asked like any other log shown here (checkKeyLog), so a contact this agent
	// already knows is held to what the watchers and the open alerts say of it
	// as a new one is.
	checked, err := s.checkKeyLog(context.Background(), shownKeyLog{
		AID: aid, Records: events, Source: watcher.SourceOOBI, From: stored.OobiURL,
	})
	if err != nil {
		return kelCheckResult{State: kelFailed, Reason: err.Error(), CheckedAt: now, stopped: true}
	}
	if checked.notRun != nil {
		return kelCheckResult{
			State: kelUnchecked, Key: stored.PublicKey,
			Reason: fmt.Sprintf("the check could not run: %v", checked.notRun), CheckedAt: now,
		}
	}
	// Verified with no current key is not verified, and the stored key does not
	// stand in for it (checkedKeyLog.verified).
	if !checked.verified {
		return kelCheckResult{State: kelFailed, Reason: checked.whyNotVerified(), CheckedAt: now}
	}
	// Record what was found, so the current key survives a restart and so
	// anything reading the history later sees the latest check rather than the
	// first one.
	//
	// A save the store REFUSES fails the check, and the key it replayed is not
	// returned. The store holds the log this machine trusts and will not let one
	// that does not carry on from it replace it, so a key read from the refused
	// log is a key the store would not vouch for: answering "verified, use this
	// key" for it is how a retired key is handed to a caller that is about to
	// authenticate with it.
	if serr := s.keepCheckedKeyLog(checked); serr != nil {
		if errors.Is(serr, store.ErrLogDoesNotExtend) {
			return kelCheckResult{
				State: kelFailed, CheckedAt: now,
				Reason: "the key history they publish does not carry on from the one this agent already trusts for them",
			}
		}
		return kelCheckResult{
			State: kelFailed, CheckedAt: now,
			Reason: fmt.Sprintf("their key history checked out but could not be recorded: %v", serr),
		}
	}
	return kelCheckResult{
		State: kelVerifiedNow, Key: checked.key, CheckedAt: now,
		Witnessed: checked.witnessed, WitnessThreshold: checked.witnessThreshold,
	}
}

func (s *CoreServer) fetchKELFromOOBI(oobiURL string) ([]map[string]interface{}, error) {
	return fetchKELWith(s.peerClient(15*time.Second, oobiURL), oobiURL)
}

// fetchKELWith reads the key log served at oobiURL through client, which the
// caller chooses by who wrote the address.
func fetchKELWith(client *http.Client, oobiURL string) ([]map[string]interface{}, error) {
	resp, err := client.Get(oobiURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("their address answered %d", resp.StatusCode)
	}
	var body struct {
		KEL []map[string]interface{} `json:"kel"`
	}
	if err := boundedread.Decode(resp.Body, 4<<20, &body); err != nil {
		return nil, err
	}
	return body.KEL, nil
}
