package login

import (
	"sync"
	"time"
)

type pendingLogin struct {
	SessionToken string
	RPSessionURL string
	Bundle       *ChallengeBundle
	Relationship *SiteRelationship
	CreatedAt    time.Time
	// Unlisted is a sign-in prepared for a consent screen that is already
	// showing it (a scanned code), so the pending list does not offer it a
	// second time.
	Unlisted bool
}

// pendingLifetime is how long a prepared sign-in is kept for its approval: the
// lifetime of the challenge it was prepared from. Approving after that would
// be refused on the challenge's own expiry anyway.
const pendingLifetime = 10 * time.Minute

// pendingMax is the most prepared sign-ins kept at once. A code scanned and
// never answered is dropped when it lapses, and the oldest goes first if more
// than this are waiting, so no number of scans grows the store without end.
const pendingMax = 64

type PendingStore struct {
	mu      sync.RWMutex
	pending map[string]*pendingLogin
	now     func() time.Time
}

func NewPendingStore() *PendingStore {
	return &PendingStore{pending: map[string]*pendingLogin{}}
}

func (s *PendingStore) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *PendingStore) lapsed(p *pendingLogin, now time.Time) bool {
	return now.Sub(p.CreatedAt) > pendingLifetime
}

func (s *PendingStore) Put(key string, p *pendingLogin) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	for k, old := range s.pending {
		if s.lapsed(old, now) {
			delete(s.pending, k)
		}
	}
	delete(s.pending, key)
	for len(s.pending) >= pendingMax {
		oldestKey, oldest := "", time.Time{}
		for k, old := range s.pending {
			if oldestKey == "" || old.CreatedAt.Before(oldest) {
				oldestKey, oldest = k, old.CreatedAt
			}
		}
		delete(s.pending, oldestKey)
	}
	s.pending[key] = p
}

func (s *PendingStore) Get(key string) (*pendingLogin, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.pending[key]
	if !ok || s.lapsed(p, s.clock()) {
		return nil, false
	}
	return p, true
}

func (s *PendingStore) Delete(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pending, key)
}

// List is the sign-ins waiting for the person's consent on the pending list:
// not lapsed, and not already on a consent screen of their own.
func (s *PendingStore) List() []*pendingLogin {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := s.clock()
	out := make([]*pendingLogin, 0, len(s.pending))
	for _, p := range s.pending {
		if p.Unlisted || s.lapsed(p, now) {
			continue
		}
		out = append(out, p)
	}
	return out
}
