package server

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"

	"identity-agent-core/atomicfile"
	"identity-agent-core/endpointrecord"
)

// A machine somebody else set up is reached through them, at an address only
// they know. An owner who founds it, or restores an identity onto it, asks it
// at that address to prove it holds its keys (GET /api/identity/proof), and
// it signs only for an origin that is its own (ADR-062). A sealed machine
// cannot be given PUBLIC_URL per machine, because its environment is part of
// its measured image, so whoever set it up tells it the origin it is served at
// on the expectation that names who may claim it, before anybody else can
// reach it (POST /api/provisioning/expect, `origin`). That is the window in
// which it is configured at all.
//
// The origin is held with the expectation, in memory, as the expectation is.
// It is kept in the data directory, and becomes one of the machine's own
// origins, only when the founding that expectation admitted commits (or the
// restore it came with goes live): an origin told by somebody whose claim never
// founded the machine is forgotten with their expectation, at the latest at a
// restart. Once the machine has an identity every expectation is refused, so
// the kept origin is not moved after its owner has it.

const servedOriginFile = "served-origin"

// recordServedOrigin keeps origin as the origin this machine is served at and
// makes it one of its own. An empty origin changes nothing.
func (s *CoreServer) recordServedOrigin(origin string) error {
	if origin == "" {
		return nil
	}
	if !isAServedOrigin(origin) {
		return fmt.Errorf("%q is not an origin an owner's device can dial: a scheme (http or https) and a host, with no path", origin)
	}
	if s.DataDir != "" {
		if err := atomicfile.Write(filepath.Join(s.DataDir, servedOriginFile), []byte(origin+"\n"), 0o600); err != nil {
			return fmt.Errorf("could not keep the origin this machine is served at: %w", err)
		}
	}
	if s.EndpointService != nil {
		s.EndpointService.SetServedOrigin(origin)
	}
	log.Printf("[provisioning] served at %s, as whoever set this machine up said", origin)
	return nil
}

// loadServedOrigin makes the origin kept in dataDir one of this machine's own,
// if one was kept. A kept value that is not an origin is reported and left
// out, never guessed at.
func (s *CoreServer) loadServedOrigin() {
	if s.DataDir == "" || s.EndpointService == nil {
		return
	}
	raw, err := os.ReadFile(filepath.Join(s.DataDir, servedOriginFile))
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		log.Printf("[provisioning] WARNING: could not read the origin this machine is served at: %v", err)
		return
	}
	origin := strings.TrimSpace(string(raw))
	if !isAServedOrigin(origin) {
		log.Printf("[provisioning] WARNING: the kept origin %q is not an origin, so it is not one of this machine's own", origin)
		return
	}
	s.EndpointService.SetServedOrigin(origin)
}

// isAServedOrigin is an origin with nothing else in it that the key proof's
// own reading (endpointrecord.OriginOf) accepts, so that a told origin is one
// an owner's device can ever match, never one kept and then silently unmet.
func isAServedOrigin(origin string) bool {
	if !isAnOrigin(origin) {
		return false
	}
	_, err := endpointrecord.OriginOf(origin)
	return err == nil
}
