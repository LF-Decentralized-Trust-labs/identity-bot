package server

import (
	"errors"
	"net/http"
	"time"
)

// An Ask a machine made ends with that machine's authorisation.
//
// A controller has the owner asked for a request it may not make itself, and
// the Ask waits for up to seven days (owner_consents.go). It waits only while
// the machine that asked is let in under the grant it had when it asked: one
// that was removed, whose grant ended by time or was withdrawn, or that was
// authorised again since, has no Ask waiting any more. What it asked for is
// neither listed for the owner nor run.
//
// That is read each time an Ask is, as its expiry and the key state it was made
// under are, and never written. So it holds however the machine's authorisation
// ended (the owner removed it, the identity's witnesses showed its removal, its
// time ran out), also where nothing could be written then, and removing a
// machine never waits for the Asks. Each Ask keeps when the grant it was made
// under was given, so a later grant to the same machine opens none of them. A
// machine's Ask that does not say so has ended, and is asked again.
//
// What could not be read ends nothing: the Ask still waits, and an answer to it
// is refused until it can be read (theAskerIsStillLetIn).
//
// An Ask the owner made rests on no machine, and is not touched.

// howAnAskerStands is a machine that asked, as it is let in now.
type howAnAskerStands struct {
	// granted is when the grant it is let in under was given.
	granted time.Time
	// ended is why it is not let in, as the owner and the machine are told it,
	// or empty.
	ended string
	// notRead is what could not be read, where that is why nothing is known.
	notRead error
}

// errGrantChanging is a machine whose grant is being written while it is read.
var errGrantChanging = errors.New("this machine's grant is being changed")

// howAnAskerStands reads how the machine aid stands, by the door's own check
// (theGrantDoesNotStand).
//
// A machine's row and the credential it names are two records, and where its
// grant is issued again under the same authorisation, or arrives from the
// device that holds the key, they are written one after the other. Between the
// two the machine reads as not let in, and it is. So a machine is taken to have
// ended only where its grant is not being issued again (issuesTheGrantAgain)
// and its row, read once more, is the one judged. Nothing here waits for a
// change of a grant: one may take as long as the witnesses do to answer, and
// this is read while the Asks are held.
func (s *CoreServer) howAnAskerStands(aid string, now time.Time) howAnAskerStands {
	for range 3 {
		g, had, err := s.controllers().Get(aid)
		if err != nil {
			return howAnAskerStands{notRead: err}
		}
		how := s.howItsRowStands(g, had, now)
		if !had || how.ended == "" {
			return how
		}
		if s.theGrantIsBeingIssuedAgain(aid) {
			return howAnAskerStands{notRead: errGrantChanging}
		}
		again, stillThere, err := s.controllers().Get(aid)
		if err != nil {
			return howAnAskerStands{notRead: err}
		}
		if stillThere && again.CredentialSAID == g.CredentialSAID &&
			again.CredentialPending == g.CredentialPending && again.GrantedAt.Equal(g.GrantedAt) {
			return how
		}
	}
	return howAnAskerStands{notRead: errGrantChanging}
}

// howItsRowStands judges a machine by its row as read, had where there is one.
func (s *CoreServer) howItsRowStands(g ControllerGrant, had bool, now time.Time) howAnAskerStands {
	if !had {
		return howAnAskerStands{ended: "the machine that asked was removed"}
	}
	if live, why := g.Live(now); !live {
		return howAnAskerStands{ended: "the machine that asked may no longer act for this identity: " + why}
	}
	if err := s.theGrantDoesNotStand(g); err != nil {
		if errors.As(err, new(aGrantNotRead)) {
			return howAnAskerStands{notRead: err}
		}
		return howAnAskerStands{ended: "the machine that asked may no longer act for this identity: " + err.Error()}
	}
	if err := s.whatOfTheGrantIsUnread(g); err != nil {
		return howAnAskerStands{notRead: err}
	}
	return howAnAskerStands{granted: g.GrantedAt}
}

// whatOfTheGrantIsUnread is what could not be read of a grant nothing read so far
// speaks against, or nil: an Ask is approved only on a grant that was read whole.
// A kept log that is damaged is not read, though the door lets a machine in on it.
func (s *CoreServer) whatOfTheGrantIsUnread(g ControllerGrant) error {
	if g.CredentialSAID != "" {
		rec, err := s.DataStore.GetCredential(g.CredentialSAID)
		if err != nil {
			return err
		}
		if rec == nil {
			return errGrantChanging
		}
		events, err := s.DataStore.GetCredentialTEL(rec.RegistrySAID, rec.SAID)
		if err == nil && len(events) > 0 {
			_, err = statusOfTheKeptLog(rec.SAID, events)
		}
		return err
	}
	if !g.CredentialPending {
		return nil
	}
	state, err := s.waitingStateOfOrWhyNot(g.ControllerAID)
	if err == nil && (state == SigningStatusRefused || state == SigningStatusExpired) {
		// It ended, or could be read again, since it was judged.
		return errGrantChanging
	}
	return err
}

// grantIssuedAgainKey marks, among what the server keeps for its parts
// (addonStates), a machine whose grant is being issued again.
type grantIssuedAgainKey struct{ aid string }

// issuesTheGrantAgain marks aid's grant as being issued again under the same
// authorisation, from before the earlier credential is withdrawn until done is
// called, once the row names the new one or nothing more will be written. The
// caller holds grantsMu, so there is one mark at a time.
func (s *CoreServer) issuesTheGrantAgain(aid string) (done func()) {
	key := grantIssuedAgainKey{aid}
	s.addonStates.m.Store(key, true)
	return func() { s.addonStates.m.Delete(key) }
}

func (s *CoreServer) theGrantIsBeingIssuedAgain(aid string) bool {
	_, marked := s.addonStates.m.Load(grantIssuedAgainKey{aid})
	return marked
}

// whyItEnded says why rec ended with the machine that asked for it, which
// stands as given, or "" where it did not or that could not be read.
func (h howAnAskerStands) whyItEnded(rec *ownerConsentRecord) string {
	switch {
	case h.ended != "" || h.notRead != nil:
		return h.ended
	case rec.AskerGranted.IsZero():
		return "the authorisation the machine had when it asked is not known"
	case !h.granted.Equal(rec.AskerGranted):
		return "the machine that asked was removed, or authorised again, after it asked"
	}
	return ""
}

// whatAsksRestOn is what every Ask still waiting rests on, for one pass over
// them: this Identity Agent's key state, and the machines that asked, each read
// once.
type whatAsksRestOn struct {
	s        *CoreServer
	keyState string
	askers   map[string]howAnAskerStands
}

func (s *CoreServer) asksRestOn(keyState string) *whatAsksRestOn {
	return &whatAsksRestOn{s: s, keyState: keyState, askers: map[string]howAnAskerStands{}}
}

// endedWithItsAsker says why rec, still waiting, ended with the machine that
// asked for it, or "".
func (on *whatAsksRestOn) endedWithItsAsker(rec *ownerConsentRecord, now time.Time) string {
	if rec.AskedBy.Kind == "owner" {
		return ""
	}
	how, read := on.askers[rec.AskedBy.AID]
	if !read {
		how = on.s.howAnAskerStands(rec.AskedBy.AID, now)
		on.askers[rec.AskedBy.AID] = how
	}
	return how.whyItEnded(rec)
}

// theAskerIsStillLetIn refuses an answer to rec unless the machine that asked
// is let in now, under the grant it had when it asked. Where that cannot be
// read, nothing runs and the Ask still waits.
func (s *CoreServer) theAskerIsStillLetIn(rec *ownerConsentRecord) *consentRefusal {
	if rec.AskedBy.Kind == "owner" {
		return nil
	}
	how := s.howAnAskerStands(rec.AskedBy.AID, time.Now().UTC())
	if how.notRead != nil {
		return theAskerCouldNotBeRead()
	}
	if why := how.whyItEnded(rec); why != "" {
		return endedWithTheAsker(why)
	}
	return nil
}

func theAskerCouldNotBeRead() *consentRefusal {
	return consentRefused(http.StatusServiceUnavailable,
		"whether the machine that asked may still act for this identity could not be read, so nothing was done; the request still waits, and cannot be approved until that can be read")
}

func endedWithTheAsker(why string) *consentRefusal {
	return consentRefused(http.StatusGone, "%s, so this request has ended and nothing was done", why)
}
