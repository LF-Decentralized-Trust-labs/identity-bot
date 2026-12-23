package backup

import (
	"errors"
	"time"
)

// A DESTINATION HOLDS THE COMPLETE ARCHIVE ITS ARCHIVES OF CHANGES FOLLOW.
//
// There is one chain for every destination: a complete archive, then
// archives of what changed since. An archive of changes restores only on top
// of the complete one it follows, so a destination that was not sent that
// complete archive (the line failed, it was turned off, it could not be
// reached that day) holds nothing a restore would take from then on, whatever
// arrives after it.
//
// So a destination is judged by when it last received a complete archive
// against when the chain's was made:
//
//   - one whose own is older than the chain's holds none, and the next run
//     is a complete archive, for every destination. If that fails too it is
//     tried a day after a complete archive was last tried there
//     (readyToRetryFull), so a destination that cannot be reached makes one
//     run a day a complete one and no more, however long it stays away;
//   - until a complete archive arrives, an archive of changes that does
//     arrive does not make it good: its error stays, and status goes on
//     saying so.
var errHoldsNoCompleteArchive = errors.New("this destination was not sent the complete archive that the archives of changes follow, " +
	"so nothing it holds would restore; a complete archive is sent to it next")

// holdsTheChainsCompleteArchive is whether this destination was sent a
// complete archive no older than the one the chain's archives of changes
// follow. A chain that has none yet is followed by nothing.
func (d Destination) holdsTheChainsCompleteArchive(chainsAt string) bool {
	if d.LastFullAt == "" {
		return false
	}
	chains, err := time.Parse(time.RFC3339, chainsAt)
	if err != nil {
		return true
	}
	own, err := time.Parse(time.RFC3339, d.LastFullAt)
	if err != nil {
		return false
	}
	return !own.Before(chains)
}
