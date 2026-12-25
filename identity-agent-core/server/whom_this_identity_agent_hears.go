package server

import (
	"errors"
	"fmt"
	"log"
	"slices"
	"sync"
	"time"

	"identity-agent-core/ratewindow"
	"identity-agent-core/store"
)

// Holding somebody's messaging keys is not having agreed to hear from them.
//
// A peer record says only how to open what somebody seals. It is written for a
// contact, for an owner when a machine is adopted, for one of our own AI agents,
// and for anybody a message is sent to, and it is kept apart from the contact.
// So a message or a sealed request is taken only where the owner's word for its
// sender stands now: removing a contact, or declining one, takes it back.

// hears reports whether what p seals, whose keys are held, is taken here: a
// message in the inbox, or a sealed request, which its route then holds to that
// route's own rules. Anybody else is met as a stranger is.
//
// The doors ask it in its two parts: the owner's word before an envelope is
// opened, and the rest only once it has opened, so that naming a sender makes
// nobody read a log.
func (s *CoreServer) hears(p peerRecord, aid string) (bool, error) {
	if agreed, err := s.agreedToHear(p, aid); err == nil && agreed {
		return true, nil
	}
	return s.hearsOnceProven(p, aid)
}

// agreedToHear reports the owner's own word for aid: a contact they agreed to,
// or a peer they added by its keys.
func (s *CoreServer) agreedToHear(p peerRecord, aid string) (bool, error) {
	if s.DataStore == nil {
		return false, errors.New("the contacts are not open")
	}
	c, err := s.DataStore.GetContact(aid)
	if err != nil {
		return false, err
	}
	if c == nil {
		return p.AddedByOwner, nil
	}
	return theOwnerAgreedTo(c), nil
}

// hearsOnceProven reports whether aid, who sealed something with p's keys and
// for whom no word of the owner's was found, is one of our own or an add-on's
// sender. The contacts are asked again last, so that one that cannot be read is
// said only of somebody who is neither.
func (s *CoreServer) hearsOnceProven(p peerRecord, aid string) (bool, error) {
	if s.DataStore == nil {
		return false, errors.New("the contacts are not open")
	}
	ours, unread := s.isOneOfOursBy(aid, s.ownersForTheDoors)
	if ours {
		return true, nil
	}
	if _, ok := s.sealedSenderOfAnAddon(aid); ok {
		return true, nil
	}
	if agreed, err := s.agreedToHear(p, aid); err != nil || agreed {
		return agreed, err
	}
	if unread != nil {
		return false, unread
	}
	if p.Removed {
		if _, _, err := s.peerNotRemoved(aid); err != nil {
			log.Printf("[didcomm] the messaging keys of %s are still kept: %v", aid, err)
		}
	}
	return false, nil
}

// ownersAtTheDoors is what one server's key log last said of its owners. The
// zero value is ready to use.
type ownersAtTheDoors struct {
	mu     sync.Mutex
	reads  *ratewindow.Window
	began  time.Time
	of     string // the identity they are the owners of, "" when nothing was read
	owners []string
	err    error
}

// ownerReadsPerSecond bounds how often messages make this Identity Agent read
// its own key log, over all senders together.
const ownerReadsPerSecond = 5

// ownersForTheDoors is ownersOfOwnIdentity for a sender who is proven, and may
// be anybody whose keys are held. The log is read for each until it has been
// read ownerReadsPerSecond times within a second; whoever comes then gets the
// last answer, so many messages from one sender cost no more than that, and
// keep no owner out. Whoever waited while a reading began and ended takes what it
// said, so nobody waits for more than two. Only that one answer is kept.
func (s *CoreServer) ownersForTheDoors(aid string) ([]string, error) {
	d, came := &s.ownersAtDoors, time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.reads == nil {
		d.reads = ratewindow.New(ownerReadsPerSecond, time.Second, 0, nil)
	}
	if d.of == aid && d.began.After(came) {
		return d.owners, d.err
	}
	if d.reads.Allow("") || d.of != aid {
		d.began = time.Now()
		d.owners, d.err = s.ownersOfOwnIdentity(aid)
		d.of = aid
	}
	return d.owners, d.err
}

// theOwnerAgreedTo reports a contact that is there by the owner's own act: one
// they accepted or added, or met by something they did, such as signing in to a
// site or taking an invite. Not one that asked and waits for an answer, nor one
// the owner declined.
func theOwnerAgreedTo(c *store.ContactRecord) bool {
	switch c.Status {
	case "accepted", "pending_outbound", "verified", "unverified", "unchecked":
		return true
	}
	return false
}

// isOneOfOurs reports whether aid is this identity itself, an owner of it, an
// Identity Agent this device's owner identities own, or an AI agent held here:
// whoever writes here, and is written to, without being a contact.
func (s *CoreServer) isOneOfOurs(aid string) (bool, error) {
	return s.isOneOfOursBy(aid, s.ownersOfOwnIdentity)
}

// isOneOfOursBy is isOneOfOurs with ownersOf to say whom this identity's log
// names. A list that cannot be read says nothing of who is on the others: each
// is asked, and only where none of them answers yes is it said that it cannot be
// told. An owner is not kept out by a damaged list of assets.
func (s *CoreServer) isOneOfOursBy(aid string, ownersOf func(string) ([]string, error)) (bool, error) {
	id, unread := s.DataStore.GetIdentity()
	if id != nil && id.AID == aid {
		return true, nil
	}
	ref, err := s.lookupAgentAssetByAID(aid)
	if ref != nil {
		return true, nil
	}
	unread = errors.Join(unread, err)
	owned, err := s.DataStore.MachineOwnerIdentities()
	if slices.ContainsFunc(owned, func(o store.MachineOwnerIdentity) bool {
		return o.AnchoredM == aid && o.GivenUpFor == ""
	}) {
		return true, nil
	}
	unread = errors.Join(unread, err)
	// Its owners are whom its log names, and where that names none, whom it was
	// sealed to: the order ownerAuthority answers in. While the log cannot be
	// read, whom it was sealed to is still let in, as there, and of anybody else
	// it cannot be told.
	if id != nil && s.KeriDriver != nil {
		owners, err := ownersOf(id.AID)
		if slices.Contains(owners, aid) {
			return true, nil
		}
		if len(owners) > 0 {
			return false, unread
		}
		unread = errors.Join(unread, err)
	}
	sealed, err := s.sealedOwnerAuthority()
	if err == nil && sealed.AID == aid {
		return true, nil
	}
	if theSealCannotBeRead(err) {
		unread = errors.Join(unread, err)
	}
	return false, unread
}

// forgetPeer ends what a contact's messaging keys were kept for, in both
// directions: nothing they seal is opened as theirs, and nothing is sealed to
// them. One of our own keeps its record, which it is also known by when it is
// not writing as a contact; so does somebody of whom that cannot be told now.
// The owner's word for them ends all the same, and their keys go as soon as it
// is found that they are not, or no longer, one of our own (peerNotRemoved).
//
// forgetContact then deletes the contact, before anything else may change the
// keys or the contact: whatever was asked of them before, and is answered after,
// finds that they are gone (rememberPeerAt, changeContact).
func (s *CoreServer) forgetPeer(aid string, forgetContact func() error) error {
	ours, err := s.isOneOfOurs(aid)
	if err != nil {
		log.Printf("[didcomm] the messaging keys of %s are kept for now, because whether it is one of our own cannot be told: %v", aid, err)
	}
	didcommMu.Lock()
	defer didcommMu.Unlock()
	peers, lerr := s.loadPeers()
	if lerr != nil {
		return lerr
	}
	if p, held := peers[aid]; held {
		if ours || err != nil {
			p.AddedByOwner, p.Removed = false, true
			peers[aid] = p
		} else {
			delete(peers, aid)
		}
		if err := s.savePeers(peers); err != nil {
			return err
		}
	}
	return forgetContact()
}

// peerNotRemoved is peerFor for whoever is about to seal something to aid, or to
// ask for its keys. The keys of a removed contact are still held only for as long
// as it is, or may be, one of our own: they are deleted here once it is not, and
// not used while that cannot be told.
func (s *CoreServer) peerNotRemoved(aid string) (peerRecord, bool, error) {
	p, held, err := s.peerFor(aid)
	if err != nil || !held || !p.Removed {
		return p, held, err
	}
	if agreed, err := s.agreedToHear(p, aid); err != nil || agreed {
		return p, agreed, err
	}
	ours, err := s.isOneOfOurs(aid)
	if ours {
		return p, true, nil
	}
	if err != nil {
		return peerRecord{}, false, fmt.Errorf("%s was removed, and whether it is one of our own cannot be told: %w", aid, err)
	}
	didcommMu.Lock()
	defer didcommMu.Unlock()
	peers, err := s.loadPeers()
	if err != nil {
		return peerRecord{}, false, err
	}
	// Whoever was added again meanwhile has a record without the mark, or a
	// contact.
	now, held := peers[aid]
	if held && !now.Removed {
		return now, true, nil
	}
	if agreed, err := s.agreedToHear(now, aid); err != nil || agreed {
		return now, held && agreed, err
	}
	if held {
		delete(peers, aid)
		return peerRecord{}, false, s.savePeers(peers)
	}
	return peerRecord{}, false, nil
}

// changeContact saves what change makes of the contact aid as it is held now,
// or reports that there is none. A contact removed meanwhile is not written
// back.
func (s *CoreServer) changeContact(aid string, change func(*store.ContactRecord) error) (*store.ContactRecord, error) {
	didcommMu.Lock()
	defer didcommMu.Unlock()
	c, err := s.DataStore.GetContact(aid)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errNoSuchContact
	}
	if err := change(c); err != nil {
		return nil, err
	}
	return c, s.DataStore.SaveContact(*c)
}

var errNoSuchContact = errors.New("there is no such contact, or it was removed meanwhile")
