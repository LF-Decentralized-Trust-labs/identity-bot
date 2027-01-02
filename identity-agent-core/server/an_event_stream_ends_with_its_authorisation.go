package server

import (
	"bytes"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"identity-agent-core/login"
)

// An event stream stands only while what admitted it does.
//
// A stream goes on after the gate let it in, so it keeps who opened it, and
// that is asked again before each event is sent, at every ping, and at once
// when a machine is removed (EventHub.AskAgain). It is asked of the records as
// they are then, not told by whatever changed them: an authorisation that runs
// out has no moment at which anything is told of it.
//
// It is the gate's own question, so a stream that is closed can be opened
// again by whoever the gate still admits: closing one too many costs a
// reconnection. A change of owner ends the streams opened before it, and not
// the authorisation of a machine, which the gate holds to its own rules.

// whoOpenedAStream is what admitted a stream, as it was when it was opened.
type whoOpenedAStream struct {
	// atThisComputer is the owner at this computer.
	atThisComputer bool
	// owner is the owner who signed for it, with the key they signed with.
	owner *OwnerAuthority
	// machine is the machine the owner authorised, where one opened it.
	machine aMachineLetIn
}

// whoOpens is who r's stream is opened by, from what the gate admitted it as.
// A request the gate named nobody for opens none.
func (s *CoreServer) whoOpens(r *http.Request) (whoOpenedAStream, error) {
	// An event stream is asked for without a body.
	if r.ContentLength != 0 {
		return whoOpenedAStream{}, fmt.Errorf("an event stream is asked for without a body")
	}
	return s.whoWasLetIn(r)
}

// whoWasLetIn is whoOpens without what holds for an event stream alone.
func (s *CoreServer) whoWasLetIn(r *http.Request) (whoOpenedAStream, error) {
	if g, ok := TheControllerThatAsked(r); ok {
		owners, err := s.whoOwnsThisIdentity()
		if err != nil {
			return whoOpenedAStream{}, aGrantNotRead{err, err}
		}
		return whoOpenedAStream{machine: aMachineLetIn{grant: g, owners: owners}}, nil
	}
	if owner, ok := r.Context().Value(theOwnerWhoSignedKey{}).(OwnerAuthority); ok {
		return whoOpenedAStream{owner: &owner}, nil
	}
	if how, _ := r.Context().Value(theGateAdmittedTheOwnerKey{}).(string); how == ownerAtThisComputer {
		return whoOpenedAStream{atThisComputer: true}, nil
	}
	// A sealed request, or one run on the owner's consent, is answered whole
	// and has no connection to stream over.
	return whoOpenedAStream{}, fmt.Errorf("a connection that stays open is opened by the owner, or by a machine the owner authorised")
}

// mayStillListen says why a stream's opener no longer stands, or nil. What
// cannot be read does not stand.
func (s *CoreServer) mayStillListen(who whoOpenedAStream) error {
	if who.atThisComputer {
		// Proved by the secret this process was started with, which is the
		// same for as long as it runs.
		return nil
	}
	if who.owner != nil {
		// A log that cannot be read does not say who owns this identity.
		if _, err := s.whoOwnsThisIdentity(); err != nil {
			return err
		}
		return s.theOwnerStillStands(who.owner)
	}
	// This may wait for the witnesses, and holds up no stream but this one.
	return s.theMachineStillStands(who.machine)
}

// isOneKey is whether a and b are the same key, however each is written.
func isOneKey(a, b string) bool {
	if a == b {
		return true
	}
	ka, err := login.DecodeVerkey(a)
	if err != nil {
		return false
	}
	kb, err := login.DecodeVerkey(b)
	return err == nil && bytes.Equal(ka, kb)
}

// whoOwnsThisIdentity names the owners now, whatever order they are kept in:
// those its key log names, or the sealed record's where the log names none. A
// log that cannot be read is not one that names none.
func (s *CoreServer) whoOwnsThisIdentity() (string, error) {
	if s.DataStore != nil && s.KeriDriver != nil {
		id, err := s.DataStore.GetIdentity()
		if err != nil {
			return "", err
		}
		if id != nil && id.AID != "" {
			owners, err := s.ownersOfOwnIdentity(id.AID)
			if err != nil {
				return "", fmt.Errorf("this identity's key log could not be read for its owners: %w", err)
			}
			if len(owners) > 0 {
				owners = append([]string(nil), owners...)
				sort.Strings(owners)
				return strings.Join(owners, " "), nil
			}
		}
	}
	oa, err := s.ownerAuthority()
	if err != nil {
		return "", err
	}
	return oa.AID, nil
}
