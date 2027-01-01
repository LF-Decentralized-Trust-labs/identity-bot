package server

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"identity-agent-core/internal/jsonreply"
)

// A request refused because what it rests on could not be read.
//
// A refusal says one of two things. Either the caller may not do this, or this
// Identity Agent could not find out: its witnesses did not answer, or a record
// it keeps could not be read (aGrantNotRead). Both refuse, and nothing is
// carried out. They are answered apart, 403 and 503, because the caller does
// different things with them: a computer told that it is not authorised asks
// its owner to authorise it again, which helps nothing while the Identity Agent
// cannot check, and one told that it could not be checked asks again later.
//
// WHO IS TOLD. The 503 is given only where the refusal already said as much, or
// to a caller that proved which machine, owner or app it is. Where a read fails
// before that proof, it is either the same answer whoever the request names
// (theControllerBehindIf), or it stays the refusal everybody gets, which says
// nothing of it.

// reasonCouldNotCheck is the reason code of every such answer.
const reasonCouldNotCheck = "could_not_check"

// refuseWhatCouldNotBeRead answers 503 when err refuses because something could
// not be read, and says whether it did.
func refuseWhatCouldNotBeRead(w http.ResponseWriter, err error) bool {
	if !errors.As(err, new(aGrantNotRead)) {
		return false
	}
	jsonreply.Write(w, http.StatusServiceUnavailable, map[string]string{
		"error": "not_checked", "reason": reasonCouldNotCheck, "detail": err.Error(),
	})
	return true
}

// refusedWhileNotLevel is the refusal of the machine aid while the key log kept
// here is not known to be level with what the witnesses hold, for notLevel. It
// always refuses. What is on record here is asked first, so that a machine it
// shows to be removed or withdrawn is told that, whether or not the witnesses
// answer.
func (s *CoreServer) refusedWhileNotLevel(aid string, notLevel error) error {
	g, live, err := s.controllers().Live(aid, time.Now().UTC())
	if err == nil && !live {
		return noLongerAuthorised(errors.New("it was removed, or its authorisation has ended"))
	}
	if err == nil {
		if why := s.theGrantDoesNotStand(g); why != nil && !errors.As(why, new(aGrantNotRead)) {
			return noLongerAuthorised(why)
		}
	}
	return aGrantNotRead{notLevel, notLevel}
}

// noLongerAuthorised is the refusal of a machine whose grant does not stand, for
// why; or, where that could not be read, that.
func noLongerAuthorised(why error) error {
	if errors.As(why, new(aGrantNotRead)) {
		return why
	}
	return fmt.Errorf("this machine is no longer authorised to act for this identity: %s. "+
		"Ask the owner to authorise it again from the machine holding the identity", why)
}
