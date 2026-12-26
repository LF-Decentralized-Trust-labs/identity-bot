package asset

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"identity-agent-core/atomicfile"
	"identity-agent-core/enrolsecret"
	"identity-agent-core/store"
)

type Store struct {
	mu             sync.RWMutex
	dataDir        string
	assetsPath     string
	invitesPath    string
	membersPath    string
	requestsPath   string
	empInvitesPath string
	employeesPath  string
	// enrolSecrets holds the digests of unused enrolment secrets; the records
	// in asset_enrolments.json say what each was issued for.
	enrolSecrets *enrolsecret.Store
	assetsErr    error // why assets.json could not be read; nil when it could
	secretsErr   error // why a file that can hold a secret could not be read
	notLoaded    error // why nothing is saved: the files a restore wrote could not be loaded
	assets       map[string]Asset
	invites      map[string]AssetInvite
	members      []AssetMember
	requests     []AssetAccessRequest
	empInvites   map[string]EmployeeInvite
	employees    map[string]Employee // keyed by PairwiseAID
}

func NewStore(dataDir string) (*Store, error) {
	s := &Store{
		dataDir:        dataDir,
		assetsPath:     filepath.Join(dataDir, store.AssetsFile),
		invitesPath:    filepath.Join(dataDir, "asset_invites.json"),
		membersPath:    filepath.Join(dataDir, "asset_members.json"),
		requestsPath:   filepath.Join(dataDir, "asset_requests.json"),
		empInvitesPath: filepath.Join(dataDir, "employee_invites.json"),
		employeesPath:  filepath.Join(dataDir, "employees.json"),
		enrolSecrets:   enrolsecret.Open(filepath.Join(dataDir, "asset_enrolment_secrets.json")),
		assets:         map[string]Asset{},
		invites:        map[string]AssetInvite{},
		members:        []AssetMember{},
		requests:       []AssetAccessRequest{},
		empInvites:     map[string]EmployeeInvite{},
		employees:      map[string]Employee{},
	}
	// On a load error the store is returned alongside it, with the assets
	// reads reporting that error, so a caller that holds on to it cannot
	// mistake an unreadable store for an empty one. Never rewrites a file.
	//
	loadErr := s.load()
	// Only the three files that can hold a secret (asset_invites.json,
	// employee_invites.json, asset_enrolments.json) stop the agent: clear
	// codes may still be on them, and they cannot be ruled out unread. Any
	// other unreadable file leaves the store returned with its error, so the
	// asset routes answer 503 naming it and everything else keeps running.
	if s.secretsErr != nil {
		return s, fmt.Errorf("%w: %v", ErrSecretsNotMigrated, s.secretsErr)
	}
	// Secrets an earlier version stored in the clear are carried to digests
	// now, before anything is served. If the rewrite fails the store does not
	// start: clear secrets left on disk are what this exists to prevent.
	if err := s.migrateSecrets(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSecretsNotMigrated, err)
	}
	if loadErr != nil {
		return s, loadErr
	}
	return s, nil
}

// ErrSecretsNotMigrated is why a store would not start: one of the files that
// can hold an invite or enrolment secret could not be read, or secrets an
// earlier version saved in the clear could not be rewritten as digests. The
// error names the file.
var ErrSecretsNotMigrated = errors.New("asset store: clear invite or enrolment secrets could not be rewritten as digests, so it will not start")

// migrateSecrets moves every secret an earlier version stored in the clear —
// asset invites and employee invites keyed by their code, enrolments keyed by
// their token — onto digests, and rewrites each file without them.
func (s *Store) migrateSecrets() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for k, inv := range s.invites {
		if inv.Token == "" {
			continue
		}
		delete(s.invites, k)
		inv.ID, inv.Token = enrolsecret.Digest(inv.Token), ""
		s.invites[inv.ID] = inv
		changed = true
	}
	if changed {
		if err := s.saveLocked(s.invitesPath, s.invites); err != nil {
			return err
		}
	}
	changed = false
	for k, inv := range s.empInvites {
		if inv.Token == "" {
			continue
		}
		delete(s.empInvites, k)
		inv.ID, inv.Token = enrolsecret.Digest(inv.Token), ""
		s.empInvites[inv.ID] = inv
		changed = true
	}
	if changed {
		if err := s.saveLocked(s.empInvitesPath, s.empInvites); err != nil {
			return err
		}
	}
	return s.migrateEnrolments()
}

// readJSON loads one store file into v. A missing file is legitimately empty
// and leaves v untouched; anything else (permission, I/O, corrupt JSON) is an
// error naming the file. The file is never rewritten.
func readJSON(path string, v interface{}) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("asset store: cannot read %s: %w", path, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("asset store: %s is not valid JSON: %w", path, err)
	}
	return nil
}

func (s *Store) load() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.assetsErr = readJSON(s.assetsPath, &s.assets)
	if s.assetsErr != nil {
		s.assets = map[string]Asset{}
	}
	for id, a := range s.assets {
		s.assets[id] = a.asThisVersionReads()
	}
	var errs, secretErrs []error
	errs = append(errs, s.assetsErr)
	for _, f := range []struct {
		path   string
		v      interface{}
		secret bool
	}{
		{s.invitesPath, &s.invites, true},
		{s.membersPath, &s.members, false},
		{s.requestsPath, &s.requests, false},
		{s.empInvitesPath, &s.empInvites, true},
		{s.employeesPath, &s.employees, false},
	} {
		err := readJSON(f.path, f.v)
		errs = append(errs, err)
		if f.secret {
			secretErrs = append(secretErrs, err)
		}
	}
	s.secretsErr = errors.Join(secretErrs...)
	return errors.Join(errs...)
}

// HoldForARestore keeps every use of the store waiting while a restore replaces
// its files. The function it answers loads them again, as a start does, and lets
// the uses go on. Nothing from before stays: where a file cannot be loaded, only
// what was loaded from the others is held, the assets answer the error, no
// new entry is taken and nothing is saved until every file loads.
func (s *Store) HoldForARestore() (loadAgain func() error) {
	s.mu.Lock()
	return func() error {
		defer s.mu.Unlock()
		now, err := NewStore(s.dataDir)
		s.assetsErr, s.notLoaded = err, err
		if now == nil {
			now = &Store{assets: map[string]Asset{}, invites: map[string]AssetInvite{}, empInvites: map[string]EmployeeInvite{}, employees: map[string]Employee{}}
		}
		s.assets, s.invites, s.members = now.assets, now.invites, now.members
		s.requests, s.empInvites, s.employees = now.requests, now.empInvites, now.employees
		return err
	}
}

func (s *Store) saveLocked(path string, v interface{}) error {
	if s.notLoaded != nil {
		return s.notLoaded
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return atomicfile.Write(path, b, 0o600)
}

// Assets
func (s *Store) ListAssets() ([]Asset, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.assetsErr != nil {
		return nil, s.assetsErr
	}
	out := make([]Asset, 0, len(s.assets))
	for _, a := range s.assets {
		out = append(out, a)
	}
	return out, nil
}

// HasAssetOfType reports whether any asset of the given type is held, without
// copying the store.
func (s *Store) HasAssetOfType(assetType string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.assetsErr != nil {
		return false, s.assetsErr
	}
	for _, a := range s.assets {
		if a.AssetType == assetType {
			return true, nil
		}
	}
	return false, nil
}

// GetAsset returns the asset, found=false when it is not held, or an error when
// the store could not be read: an unreadable store is not an empty one.
func (s *Store) GetAsset(id string) (Asset, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.assetsErr != nil {
		return Asset{}, false, s.assetsErr
	}
	a, ok := s.assets[id]
	return a, ok, nil
}

func (s *Store) UpsertAsset(a Asset) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.assetsErr != nil {
		return s.assetsErr
	}
	before, had := s.assets[a.ID]
	s.assets[a.ID] = a
	return s.saveAssetsOrPutBackLocked(a.ID, before, had)
}

// saveAssetsOrPutBackLocked saves the assets. When they cannot be saved, the
// asset id is what it was before, here and in the file: a change answered as
// not made is not in force either, nor after a restart. The file is written
// again because a save can fail after the file was replaced, when its folder
// cannot be flushed to disk.
func (s *Store) saveAssetsOrPutBackLocked(id string, before Asset, had bool) error {
	err := s.saveAssetsLocked()
	if err != nil {
		if had {
			s.assets[id] = before
		} else {
			delete(s.assets, id)
		}
		_ = s.saveAssetsLocked()
	}
	return err
}

// saveAssetsLocked writes every asset in the form an older version reads.
func (s *Store) saveAssetsLocked() error {
	kept := make(map[string]Asset, len(s.assets))
	for k, a := range s.assets {
		kept[k] = a.asAnOlderVersionReads()
	}
	return s.saveLocked(s.assetsPath, kept)
}

func (s *Store) DeleteAsset(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.assetsErr != nil {
		return s.assetsErr
	}
	before, had := s.assets[id]
	delete(s.assets, id)
	return s.saveAssetsOrPutBackLocked(id, before, had)
}

// Invites
//
// An invite is kept under the digest of its code, never the code (package
// enrolsecret). A code presented is found by comparing it in constant time to
// every stored digest.

// CreateInvite records an invite for the code in inv.Token. The code is not
// stored: only its digest, which becomes the invite's ID.
func (s *Store) CreateInvite(inv AssetInvite) error {
	if inv.Token == "" {
		return errors.New("an invite needs a code")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.notLoaded != nil {
		return s.notLoaded
	}
	inv.ID, inv.Token = enrolsecret.Digest(inv.Token), ""
	s.invites[inv.ID] = inv
	return s.saveLocked(s.invitesPath, s.invites)
}

// findInviteLocked returns the ID of the invite a presented code belongs to.
// It compares against every invite and never stops early.
func (s *Store) findInviteLocked(token string) (string, bool) {
	id, found := "", false
	if token == "" {
		return "", false
	}
	for key, inv := range s.invites {
		if enrolsecret.Equal(token, inv.ID) {
			id, found = key, true
		}
	}
	return id, found
}

func (s *Store) GetInvite(token string) (AssetInvite, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.findInviteLocked(token)
	if !ok {
		return AssetInvite{}, false
	}
	return s.invites[id], true
}

func (s *Store) ListInvites(assetID string) []AssetInvite {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []AssetInvite{}
	for _, inv := range s.invites {
		if inv.AssetID == assetID {
			out = append(out, inv)
		}
	}
	return out
}

// ErrInviteExhausted is returned when a redeem names an invite already used as
// many times as it allows.
var ErrInviteExhausted = errors.New("invite is used up")

// ErrInviteNotFound is returned when a revoke names a code the store does not hold.
var ErrInviteNotFound = errors.New("no such invite")

// ErrInviteClosed is returned when a revoke names a code that is already revoked
// or already used up, so there is nothing left to withdraw.
var ErrInviteClosed = errors.New("invite is already revoked or used up")

// ErrInviteExpired is for an invite presented after the time it was made to stop being accepted.
var ErrInviteExpired = errors.New("invite has expired")

// RevokeInvite withdraws an asset invite. It says ErrInviteNotFound for a token
// it does not hold and ErrInviteClosed for one already revoked or used up, so a
// caller is never told "revoked" about a code that was not live to begin with.
// A token that belongs to a different asset than assetID is reported as not
// found, exactly like an unknown one, so a caller cannot learn which codes exist
// on other assets.
// usedUp is whether an invite has been redeemed as many times as it allows; a
// MaxUses of 0 means no limit. A used-up code is closed: it can be neither
// redeemed nor revoked.
func (inv AssetInvite) usedUp() bool {
	return inv.MaxUses > 0 && inv.UseCount >= inv.MaxUses
}

// RevokeInvite names the invite by its ID (the digest the list shows), never by
// its code: a code in a request path is written to every access log.
func (s *Store) RevokeInvite(assetID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	inv, ok := s.invites[id]
	if !ok || inv.AssetID != assetID {
		return ErrInviteNotFound
	}
	if inv.Revoked || inv.usedUp() {
		return ErrInviteClosed
	}
	inv.Revoked = true
	s.invites[id] = inv
	if err := s.saveLocked(s.invitesPath, s.invites); err != nil {
		inv.Revoked = false
		s.invites[id] = inv
		return err
	}
	return nil
}

// Members
func (s *Store) ListMembers(assetID string) []AssetMember {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []AssetMember{}
	for _, m := range s.members {
		if m.AssetID == assetID {
			out = append(out, m)
		}
	}
	return out
}

// memberIndexLocked is where the asset's member with the identifier is kept,
// or -1.
func (s *Store) memberIndexLocked(assetID, pairwiseAID string) int {
	for i, m := range s.members {
		if m.AssetID == assetID && m.PairwiseAID == pairwiseAID {
			return i
		}
	}
	return -1
}

// AddMember adds a member, once: adding somebody already on the list changes
// nothing. It is for an identifier somebody proved; see RedeemInviteFor and
// ApproveRequest, which are how a sign-in reaches it.
func (s *Store) AddMember(m AssetMember) error {
	if m.AssetID == "" || m.PairwiseAID == "" {
		return errors.New("a member needs an asset and an identifier")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.memberIndexLocked(m.AssetID, m.PairwiseAID) >= 0 {
		return nil
	}
	s.members = append(s.members, m)
	if err := s.saveLocked(s.membersPath, s.members); err != nil {
		s.members = s.members[:len(s.members)-1]
		return err
	}
	return nil
}

func (s *Store) RemoveMember(assetID, pairwiseAID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := []AssetMember{}
	for _, m := range s.members {
		if !(m.AssetID == assetID && m.PairwiseAID == pairwiseAID) {
			kept = append(kept, m)
		}
	}
	s.members = kept
	return s.saveLocked(s.membersPath, s.members)
}

// ErrInviteElsewhere is returned when an invite presented for one asset was
// made for another. It is told apart from ErrInviteNotFound only to the caller,
// never to whoever presented it.
var ErrInviteElsewhere = errors.New("the invite is for something else")

// RedeemInviteFor makes the person who signed a sign-in a member of the asset
// the invite was made for, and spends one use of the invite, in one locked
// step. The invite is named by its ID (the digest of its code), which is what
// a sign-in started with a code keeps. Somebody already a member spends
// nothing. Nothing is spent and nobody is added if either cannot be saved.
//
// The second result is true only when this call added the member, which is
// what UndoRedeem may then take back.
func (s *Store) RedeemInviteFor(inviteID, assetID string, m AssetMember) (AssetMember, bool, error) {
	if assetID == "" || m.PairwiseAID == "" {
		return AssetMember{}, false, errors.New("a member needs an asset and an identifier")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	inv, ok := s.invites[inviteID]
	switch {
	case !ok || inv.Revoked:
		return AssetMember{}, false, ErrInviteNotFound
	case inv.AssetID != assetID:
		return AssetMember{}, false, ErrInviteElsewhere
	}
	if i := s.memberIndexLocked(assetID, m.PairwiseAID); i >= 0 {
		return s.members[i], false, nil
	}
	if inv.usedUp() {
		return AssetMember{}, false, ErrInviteExhausted
	}
	m.AssetID, m.InviteToken, m.ApprovedBy = assetID, inviteID, ""
	if m.JoinedAt.IsZero() {
		m.JoinedAt = time.Now().UTC()
	}
	inv.UseCount++
	s.invites[inviteID] = inv
	if err := s.saveLocked(s.invitesPath, s.invites); err != nil {
		inv.UseCount--
		s.invites[inviteID] = inv
		return AssetMember{}, false, err
	}
	s.members = append(s.members, m)
	if err := s.saveLocked(s.membersPath, s.members); err != nil {
		s.members = s.members[:len(s.members)-1]
		inv.UseCount--
		s.invites[inviteID] = inv
		if rerr := s.saveLocked(s.invitesPath, s.invites); rerr != nil {
			return AssetMember{}, false, fmt.Errorf("%w (and the invite's use could not be given back: %v)", err, rerr)
		}
		return AssetMember{}, false, err
	}
	return m, true, nil
}

// UndoRedeem takes back a redeem RedeemInviteFor made, for a sign-in that was
// then refused: the member it added is removed and the use given back.
func (s *Store) UndoRedeem(inviteID, assetID, pairwiseAID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.memberIndexLocked(assetID, pairwiseAID)
	if i < 0 || s.members[i].InviteToken != inviteID {
		return nil
	}
	prevMembers := append([]AssetMember(nil), s.members...)
	s.members = append(s.members[:i:i], s.members[i+1:]...)
	if err := s.saveLocked(s.membersPath, s.members); err != nil {
		s.members = prevMembers
		return err
	}
	if inv, ok := s.invites[inviteID]; ok && inv.UseCount > 0 {
		inv.UseCount--
		s.invites[inviteID] = inv
		if err := s.saveLocked(s.invitesPath, s.invites); err != nil {
			inv.UseCount++
			s.invites[inviteID] = inv
			return err
		}
	}
	return nil
}

// LiveInviteFor says whether code is a live invite for the asset, and its ID.
func (s *Store) LiveInviteFor(code, assetID string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.findInviteLocked(code)
	switch {
	case !ok || s.invites[id].Revoked:
		return "", ErrInviteNotFound
	case s.invites[id].AssetID != assetID:
		return "", ErrInviteElsewhere
	case s.invites[id].usedUp():
		return "", ErrInviteExhausted
	}
	return id, nil
}

// Requests

// MaxPendingRequests is how many sign-in requests one asset keeps waiting at
// once. A request needs a signed sign-in, but an identifier costs nothing to
// make, so without a limit a stranger could grow the file without end.
const MaxPendingRequests = 200

// ErrTooManyRequests is returned when an asset already has MaxPendingRequests
// waiting and a new person asks.
var ErrTooManyRequests = errors.New("too many sign-in requests are waiting")

// ErrRequestNotFound is for a request id the asset does not hold.
var ErrRequestNotFound = errors.New("no such request")

// ErrRequestClosed is for a request already approved or declined.
var ErrRequestClosed = errors.New("the request was already answered")

// ErrRequestNamesNobody is for a request kept from before requests recorded
// who asked: approving it could add nobody.
var ErrRequestNamesNobody = errors.New("the request does not say who asked, so it cannot be approved")

func (s *Store) ListRequests(assetID string) []AssetAccessRequest {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []AssetAccessRequest{}
	for _, r := range s.requests {
		if r.AssetID == assetID {
			out = append(out, r)
		}
	}
	return out
}

func (s *Store) GetRequest(id string) (AssetAccessRequest, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.requests {
		if r.ID == id {
			return r, true
		}
	}
	return AssetAccessRequest{}, false
}

// RecordSignInRequest keeps a refused sign-in as a request for the owner. One
// person has at most one request waiting per asset: asking again updates when
// they last asked, and the name if they disclosed one. A member gets none.
// The second result is false when nothing new was made.
func (s *Store) RecordSignInRequest(assetID, pairwiseAID, name string, now time.Time) (AssetAccessRequest, bool, error) {
	if assetID == "" || pairwiseAID == "" {
		return AssetAccessRequest{}, false, errors.New("a request needs an asset and an identifier")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.memberIndexLocked(assetID, pairwiseAID) >= 0 {
		return AssetAccessRequest{}, false, nil
	}
	pending := 0
	for i := range s.requests {
		r := &s.requests[i]
		if r.AssetID != assetID || r.Status != "pending" {
			continue
		}
		if r.PairwiseAID == pairwiseAID {
			prev := *r
			t := now.UTC()
			r.AskedAgainAt = &t
			r.Asks++
			if name != "" {
				r.Name = name
			}
			if err := s.saveLocked(s.requestsPath, s.requests); err != nil {
				*r = prev
				return AssetAccessRequest{}, false, err
			}
			return *r, false, nil
		}
		pending++
	}
	if pending >= MaxPendingRequests {
		return AssetAccessRequest{}, false, ErrTooManyRequests
	}
	r := AssetAccessRequest{
		ID:          genID(),
		AssetID:     assetID,
		PairwiseAID: pairwiseAID,
		Name:        name,
		Status:      "pending",
		CreatedAt:   now.UTC(),
		Asks:        1,
	}
	s.requests = append(s.requests, r)
	if err := s.saveLocked(s.requestsPath, s.requests); err != nil {
		s.requests = s.requests[:len(s.requests)-1]
		return AssetAccessRequest{}, false, err
	}
	return r, true, nil
}

// requestIndexLocked is where the asset's request with the id is kept, or -1.
// A request of another asset is not found, so one asset's route cannot answer
// another's.
func (s *Store) requestIndexLocked(assetID, id string) int {
	for i, r := range s.requests {
		if r.ID == id && r.AssetID == assetID {
			return i
		}
	}
	return -1
}

// ApproveRequest approves a waiting request and adds who asked as a member, in
// one locked step: both are saved or neither is. by is the controller that
// approved, "" for the owner.
func (s *Store) ApproveRequest(assetID, id, by string, now time.Time) (AssetMember, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.requestIndexLocked(assetID, id)
	if i < 0 {
		return AssetMember{}, ErrRequestNotFound
	}
	r := s.requests[i]
	switch {
	case r.Status != "pending":
		return AssetMember{}, ErrRequestClosed
	case r.PairwiseAID == "":
		return AssetMember{}, ErrRequestNamesNobody
	}
	t := now.UTC()
	answered := r
	answered.Status, answered.ResolvedAt, answered.ResolvedBy = "approved", &t, by
	s.requests[i] = answered
	if err := s.saveLocked(s.requestsPath, s.requests); err != nil {
		s.requests[i] = r
		return AssetMember{}, err
	}
	if j := s.memberIndexLocked(assetID, r.PairwiseAID); j >= 0 {
		return s.members[j], nil
	}
	m := AssetMember{AssetID: assetID, PairwiseAID: r.PairwiseAID, JoinedAt: t, Name: r.Name, ApprovedBy: by}
	s.members = append(s.members, m)
	if err := s.saveLocked(s.membersPath, s.members); err != nil {
		s.members = s.members[:len(s.members)-1]
		s.requests[i] = r
		if rerr := s.saveLocked(s.requestsPath, s.requests); rerr != nil {
			return AssetMember{}, fmt.Errorf("%w (and the request could not be put back to waiting: %v)", err, rerr)
		}
		return AssetMember{}, err
	}
	return m, nil
}

// DeclineRequest declines a waiting request. Nobody is added. The person may
// ask again by signing in again, which makes a new request.
func (s *Store) DeclineRequest(assetID, id, by string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.requestIndexLocked(assetID, id)
	if i < 0 {
		return ErrRequestNotFound
	}
	r := s.requests[i]
	if r.Status != "pending" {
		return ErrRequestClosed
	}
	t := now.UTC()
	answered := r
	answered.Status, answered.ResolvedAt, answered.ResolvedBy = "denied", &t, by
	s.requests[i] = answered
	if err := s.saveLocked(s.requestsPath, s.requests); err != nil {
		s.requests[i] = r
		return err
	}
	return nil
}
