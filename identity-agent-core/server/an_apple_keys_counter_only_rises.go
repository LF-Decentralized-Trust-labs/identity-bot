package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"identity-agent-core/atomicfile"
)

// An Apple App Attest key counts the assertions it makes, and the count is
// inside what it signs. Apple's rule for whoever checks one is to keep the
// last counter accepted for the key and refuse an assertion whose counter is
// not greater. So an assertion that was accepted once is never accepted again,
// whatever it is wrapped in and whichever of its signature's two forms it
// comes with, and neither is one made before it.
//
// The last counter is kept per key, by the key's thumbprint, in a file beside
// the other records, so a restart does not lower it. It is kept after the
// key's sign-in ends: the key and its count outlive a sign-in.
//
// Limits, both accepted; in each the device signs again. Statements must arrive
// in the order the key signed them, which is Apple's rule: a later one arriving
// first leaves the earlier one refused, so a front end waits for the answer to
// one before it sends the next. And a statement refused for another reason
// after its assertion was checked has still used its counter: the counter is
// kept in the one place every statement's assertion is checked, so no caller
// can leave it out.
//
// The sign-in itself (verifyKeyPossession) is not held to the counter: its
// assertion is over the core's own challenge, which is spent before anything
// is checked.

var appleCountersLock sync.Mutex

func (s *CoreServer) appleCountersPath() string {
	return filepath.Join(s.DataDir, "apple_assertion_counters.json")
}

// anAppleKeysCounterRises records counter as the last one accepted for the key
// with this thumbprint, and refuses one that is not greater than the last. An
// error also means the counter could not be read or kept, which is not an
// answer: the assertion is then refused rather than risked.
func (s *CoreServer) anAppleKeysCounterRises(thumbprint string, counter uint32) error {
	if thumbprint == "" {
		return errors.New("an assertion's counter is kept for a key")
	}
	appleCountersLock.Lock()
	defer appleCountersLock.Unlock()
	last := map[string]uint32{}
	raw, rerr := os.ReadFile(s.appleCountersPath())
	switch {
	case os.IsNotExist(rerr):
	case rerr != nil:
		return fmt.Errorf("the counters already accepted could not be read: %w", rerr)
	default:
		if err := json.Unmarshal(raw, &last); err != nil {
			return fmt.Errorf("the counters already accepted are not readable: %w", err)
		}
		if last == nil {
			return errors.New("the counters already accepted are not readable: the file holds none")
		}
	}
	// A key with no counter kept has the zero its attestation carried.
	if counter <= last[thumbprint] {
		return errors.New("the assertion's counter has not risen since the last one accepted from this key")
	}
	last[thumbprint] = counter
	out, err := json.Marshal(last)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.DataDir, 0o700); err != nil {
		return err
	}
	if err := atomicfile.Write(s.appleCountersPath(), out, 0o600); err != nil {
		return fmt.Errorf("the assertion's counter could not be kept: %w", err)
	}
	return nil
}
