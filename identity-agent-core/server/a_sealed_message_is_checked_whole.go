package server

import (
	"net/http"
	"strings"
	"time"

	"identity-agent-core/didcomm"
)

// What an opened envelope has to be before anything of it is kept or run.
//
// An envelope that opens proves who sealed it and nothing else: its id, its
// type, the parties it names and the time it is good for are the sender's to
// choose, and which door it arrives at is up to whoever carries it. So every
// door asks the same questions of it, here, and remembers it only once they are
// all answered: the inbox, the sealed transport, and a stranger's request to
// connect.

// maxMessageID is the longest id a message may have, in bytes. A sender
// chooses its ids, and they are kept in the activity log and with the message.
const maxMessageID = 128

// messageRefusal is why an opened message is not taken.
type messageRefusal struct {
	status int
	code   string // what the inbox answers, and records
	detail string // what the sealed transport answers
}

// whyNotTaken checks an opened message whole: its id, that it is of a type
// this door takes, that what was signed names from and to, the parties it was
// authenticated as, and that it is in time. It keeps nothing. until is when the
// message lapses.
func whyNotTaken(jwm *didcomm.JWM, taken func(typ string) bool, from, to string) (until time.Time, no *messageRefusal) {
	// The id first: everything after this may keep it.
	if !usableMessageID(jwm.ID) {
		return until, &messageRefusal{http.StatusBadRequest, "message_id_unusable",
			"a message says which one it is, in at most 128 characters, with no spaces or control characters"}
	}
	if !taken(jwm.Type) {
		return until, &messageRefusal{http.StatusBadRequest, "message_type_not_taken_here",
			"a message of this type is not taken here"}
	}
	// What the sender signed must name the parties it was authenticated as,
	// or it could be shown later as somebody else's words, or as meant for
	// somebody else.
	if err := jwm.NamesParties(from, to); err != nil {
		return until, &messageRefusal{http.StatusForbidden, err.Error(),
			"what was signed does not name the two parties of this envelope"}
	}
	now := time.Now()
	until, err := time.Parse(time.RFC3339, jwm.ExpiresTime)
	if err != nil {
		return until, &messageRefusal{http.StatusForbidden, "envelope_expired", "this message does not say when it expires"}
	}
	if !now.Before(until) {
		return until, &messageRefusal{http.StatusForbidden, "envelope_expired", "this message has expired"}
	}
	// A sender does not get to decide how long we remember it for. See
	// maxEnvelopeLifetime.
	if until.After(now.Add(maxEnvelopeLifetime)) {
		return until, &messageRefusal{http.StatusForbidden, "envelope_lifetime_too_long", "this message claims to be valid for too long"}
	}
	return until, nil
}

// usableMessageID reports an id that can be kept and written to a log as it is:
// one word of printable ASCII, no longer than maxMessageID.
func usableMessageID(id string) bool {
	return id != "" && len(id) <= maxMessageID && !strings.ContainsFunc(id, func(r rune) bool {
		return r <= ' ' || r > '~'
	})
}

// hasItsOwnDoor reports a type that is taken only by the code made for it, so
// it is neither sent as a message nor taken from the inbox. One left there by
// whoever carries it is not used up: its own door still takes it.
func hasItsOwnDoor(typ string) bool {
	switch typ {
	case didcomm.TypeSealedRequest, didcomm.TypeSealedResponse, didcomm.TypeBodyEnrolment:
		return true
	}
	return false
}

func takenAtTheInbox(typ string) bool { return !hasItsOwnDoor(typ) }

func isASealedRequest(typ string) bool { return typ == sealedRequestType }

func isAContactRequest(typ string) bool { return typ == didcomm.TypeContactRequest }
