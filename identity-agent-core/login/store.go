package login

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"identity-agent-core/atomicfile"
)

// RelationshipStore is a person's relationships with named parties, by the
// identifier each key is made from (VerifiedParty.Identifier), and the record
// of the parties they forgot.
//
// There is no counter. A relationship of the key derivation contract (scheme
// 1) is found from the party's identifier and its instance, so nothing is
// allocated and nothing can be handed out twice. A relationship made before
// it (scheme 0) keeps the index it was made with and is read and signed for as
// it was.
type RelationshipStore struct {
	mu        sync.RWMutex
	path      string
	items     map[string]SiteRelationship
	forgotten map[string]uint32
	notLoaded error // why nothing is saved: the files a restore wrote could not be loaded
}

// ForgottenPartiesFile is where the parties a person forgot are kept, by the
// identifier a key with each is made from, with the instance the next
// relationship with that party takes. It travels in the backup.
const ForgottenPartiesFile = "login_forgotten_parties.json"

func NewRelationshipStore(dataDir string) (*RelationshipStore, error) {
	path := filepath.Join(dataDir, "login_relationships.json")
	s := &RelationshipStore{path: path, items: map[string]SiteRelationship{}, forgotten: map[string]uint32{}}
	if err := s.load(); err != nil {
		return nil, err
	}
	if b, err := os.ReadFile(s.forgottenPath()); err == nil {
		if err := json.Unmarshal(b, &s.forgotten); err != nil {
			return nil, fmt.Errorf("the record of forgotten parties is not readable: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return s, nil
}

// HoldForARestore keeps every use of the store waiting while a restore replaces
// its files. The function it answers loads them again, as a start does, and lets
// the uses go on. Where they cannot be loaded the store is empty, takes nothing,
// and does not save over them. A relationship it refuses is not held in memory
// either.
func (s *RelationshipStore) HoldForARestore() (loadAgain func() error) {
	s.mu.Lock()
	return func() error {
		defer s.mu.Unlock()
		now, err := NewRelationshipStore(filepath.Dir(s.path))
		s.items, s.forgotten = map[string]SiteRelationship{}, map[string]uint32{}
		if s.notLoaded = err; err == nil {
			s.items, s.forgotten = now.items, now.forgotten
		}
		return err
	}
}

func (s *RelationshipStore) forgottenPath() string {
	return filepath.Join(filepath.Dir(s.path), ForgottenPartiesFile)
}

func (s *RelationshipStore) Get(siteAID string) (SiteRelationship, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.items[siteAID]
	return r, ok
}

// All lists every relationship, in no particular order.
func (s *RelationshipStore) All() []SiteRelationship {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SiteRelationship, 0, len(s.items))
	for _, r := range s.items {
		out = append(out, r)
	}
	return out
}

func (s *RelationshipStore) Put(rel SiteRelationship) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.notLoaded != nil {
		return s.notLoaded
	}
	// Security: do not persist raw private seeds in the main relationships JSON.
	// The AID (PairwiseAID) is the handle; keys are made again from the root.
	rel.SeedB64 = ""
	s.items[rel.SiteAID] = rel
	return s.saveLocked()
}

// NextInstance is the instance the next relationship with the party whose
// identifier is context takes: 0, or one past the last one forgotten.
func (s *RelationshipStore) NextInstance(context string) uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.forgotten[context]
}

// Forget ends this person's use of their identifier with a party: the next
// relationship with it takes the next instance, so the party sees a new
// person. A relationship whose key an organisation holds as an owner's is
// not forgotten: the owner key comes from this identifier, and forgetting it
// would leave an organisation unable to be changed by the owner it lists.
func (s *RelationshipStore) Forget(context string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.notLoaded != nil {
		return s.notLoaded
	}
	rel, ok := s.items[context]
	if !ok {
		return nil
	}
	// Owner is set when an organisation takes this person's owner key. A route
	// that lets a person forget a party must also clear it when that
	// organisation no longer lists them as an owner, or they could never
	// forget an organisation they have left.
	if rel.Owner {
		return fmt.Errorf("%s holds this person's owner key, so the relationship with it is not forgotten "+
			"while that organisation lists them as an owner", context)
	}
	if rel.Scheme >= 1 && rel.Instance+1 > s.forgotten[context] {
		s.forgotten[context] = rel.Instance + 1
		b, err := json.MarshalIndent(s.forgotten, "", "  ")
		if err != nil {
			return err
		}
		if err := atomicfile.Write(s.forgottenPath(), b, 0o600); err != nil {
			return err
		}
	}
	delete(s.items, context)
	return s.saveLocked()
}

// Discard removes a relationship that was made and never used, such as one a
// joining that failed made. Nothing is recorded: nobody was shown its
// identifier, so making it again makes the same one.
func (s *RelationshipStore) Discard(context string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.items[context]; !ok {
		return nil
	}
	delete(s.items, context)
	return s.saveLocked()
}

func (s *RelationshipStore) load() error {
	b, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, &s.items)
}

func (s *RelationshipStore) saveLocked() error {
	if s.notLoaded != nil {
		return s.notLoaded
	}
	b, err := json.MarshalIndent(s.items, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	return atomicfile.Write(s.path, b, 0o600)
}

func (s *RelationshipStore) DevRelayOOBI(pairwiseAID, relayBase string) string {
	return fmt.Sprintf("%s/oobi/%s", relayBase, pairwiseAID)
}
