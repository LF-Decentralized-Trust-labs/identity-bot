package server

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"identity-agent-core/atomicfile"
	"identity-agent-core/computerform"
)

// When each machine that may act for this identity was last seen, so that its
// owner can tell the one on the desk from the one nobody has used since spring.
//
// FOR SHOWING ONLY. Nothing is admitted, refused or removed by what is kept
// here, and nothing here is signed. It is kept in a file of its own because the
// list of grants is what admits a machine, and is not rewritten every minute
// for the sake of a display. Only the last time is kept, never a history. It
// says when the machine last asked something, not that somebody was at it.

// headerControllerForm carries the machine's own word for what it is, a laptop
// or a desktop. IT IS OUTSIDE THE SIGNATURE, so it may choose a picture and
// nothing else: whatever stands between the machine and here could change it.
const headerControllerForm = "X-IA-Controller-Form"

const (
	// aSightIsRecordedAfter is how long a recorded time stands before the next
	// is written: a front end asks several times a minute.
	aSightIsRecordedAfter = time.Minute

	// aMomentAhead is how far ahead a time may lie and still be of now:
	// requests are answered beside each other.
	aMomentAhead = 5 * time.Second
)

type aSight struct {
	At time.Time `json:"at"`
	// FormSaid is computerform.Laptop or Desktop, or empty.
	FormSaid string `json:"form_said,omitempty"`
}

// of is whether this was seen of the machine as it is granted now. One from
// before the grant is of a grant that was removed since.
func (k aSight) of(g ControllerGrant) bool { return !k.At.Before(g.GrantedAt) }

// seenLock is held while the file of times is changed. IT IS NEVER WAITED FOR
// WITH grantsLock HELD, and no request waits for another's: a file that is slow
// to write, or cannot be, must not hold up letting a machine in or taking one
// away. The request that writes it, and the answer to a removal, do wait for it,
// and so do requests waiting for the check against the witnesses where that
// check finds a removal.
var seenLock sync.Mutex

// seenTried is when a time was last tried to be written, by the file and the
// machine, whether or not it could be. Without it a file that cannot be
// written would be tried again with every request. A machine approved again
// within that minute is listed without a time until it is over. seenLock
// guards it.
var seenTried = map[[2]string]time.Time{}

func (c *controllerGrants) seenPath() string {
	return filepath.Join(c.dataDir, "controller_last_seen.json")
}

// loadSeen reads what is kept. The file is replaced whole, so reading it needs
// no lock. One that is there and cannot be read is an error, and is then not
// written over: the machine nobody uses any more asks nothing, so its time would
// not come back. One that holds something else is no times.
func (c *controllerGrants) loadSeen() (map[string]aSight, error) {
	out := map[string]aSight{}
	b, err := os.ReadFile(c.seenPath())
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(b, &out) != nil || out == nil {
		return map[string]aSight{}, nil
	}
	return out, nil
}

func (c *controllerGrants) saveSeen(seen map[string]aSight) {
	b, err := json.Marshal(seen)
	if err == nil {
		err = atomicfile.Write(c.seenPath(), b, 0o600)
	}
	if err != nil {
		log.Printf("[controller] when machines were last seen could not be written: %v", err)
	}
}

// keepSeenOnlyOf drops what is kept of every machine not in all, or from
// before its grant. It returns whether anything was. Callers hold seenLock.
func (c *controllerGrants) keepSeenOnlyOf(seen map[string]aSight, all []ControllerGrant) bool {
	granted := make(map[string]ControllerGrant, len(all))
	for _, g := range all {
		granted[g.ControllerAID] = g
	}
	dropped := false
	for aid, k := range seen {
		if g, ok := granted[aid]; !ok || !k.of(g) {
			delete(seen, aid)
			if !ok {
				delete(seenTried, [2]string{c.dataDir, aid})
			}
			dropped = true
		}
	}
	return dropped
}

// forgetSeenOfTheRemoved drops the times of machines that are not granted any
// more. Everything that removes one calls it once the grants are written and
// grantsLock is let go: the machine is out by then, however long this takes.
// Where it fails, what stays is shown to nobody (addWhenSeen).
func (c *controllerGrants) forgetSeenOfTheRemoved() {
	seenLock.Lock()
	defer seenLock.Unlock()
	seen, err := c.loadSeen()
	if err != nil || len(seen) == 0 {
		return
	}
	all, err := c.All()
	if err == nil && c.keepSeenOnlyOf(seen, all) {
		c.saveSeen(seen)
	}
}

// Seen records that aid was admitted now, and the form it said it has. It
// never fails the request it is part of, and does not wait while another is
// being recorded: a machine in use asks again in a moment.
func (c *controllerGrants) Seen(aid, form string, now time.Time) {
	if !seenLock.TryLock() {
		return
	}
	defer seenLock.Unlock()
	recent := func(at time.Time) bool {
		// One that lies ahead is from before the clock was set back.
		return at.Before(now.Add(aMomentAhead)) && now.Sub(at) < aSightIsRecordedAfter
	}
	tried := [2]string{c.dataDir, aid}
	if at, ok := seenTried[tried]; ok && recent(at) {
		return
	}
	seen, err := c.loadSeen()
	if err != nil {
		seenTried[tried] = now
		log.Printf("[controller] when machines were last seen could not be read: %v", err)
		return
	}
	was, known := seen[aid]
	if known && recent(was.At) {
		return
	}
	all, err := c.All()
	if err != nil {
		return
	}
	c.keepSeenOnlyOf(seen, all)
	for _, g := range all {
		if g.ControllerAID != aid {
			continue
		}
		if form = computerform.Known(form); form == "" {
			form = seen[aid].FormSaid
		}
		seen[aid] = aSight{At: now.UTC(), FormSaid: form}
		seenTried[tried] = now
		c.saveSeen(seen)
		return
	}
	// Removed while its request was being checked: nothing is kept of it.
}

// noteThatItWasSeen records the machine whose request was just admitted.
func (s *CoreServer) noteThatItWasSeen(r *http.Request, g ControllerGrant) {
	s.controllers().Seen(g.ControllerAID, r.Header.Get(headerControllerForm), time.Now())
}

// whenSeen reads what is kept once, and returns what puts it into the row of a
// machine in the list the owner is shown.
func (c *controllerGrants) whenSeen(now time.Time) func(row map[string]any, g ControllerGrant) {
	seen, _ := c.loadSeen() // none, where it cannot be read
	return func(row map[string]any, g ControllerGrant) { addWhenSeen(row, g, seen, now) }
}

// addWhenSeen puts what is kept of g into its row. A time that lies ahead is left out: after the clock was set back, a
// machine would otherwise be shown as here until the clock had caught up.
func addWhenSeen(row map[string]any, g ControllerGrant, seen map[string]aSight, now time.Time) {
	k, ok := seen[g.ControllerAID]
	if !ok || !k.of(g) {
		return
	}
	if k.At.Before(now.Add(aMomentAhead)) {
		row["last_seen_at"] = k.At
	}
	if form := computerform.Known(k.FormSaid); form != "" {
		row["form_said"] = form
	}
}
