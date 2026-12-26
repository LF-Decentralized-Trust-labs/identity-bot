package recovery

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"identity-agent-core/authprovider"
	"identity-agent-core/devicekind"
	"identity-agent-core/keysetfiles"
	"identity-agent-core/lockgate"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
)

// aGatedDevice is a device under a gate, onto which an identity is restored
// while its secret changes.
type aGatedDevice struct {
	*aDevice
	t      *testing.T
	gate   *lockgate.Session
	secret string
	// machine is that it waits to be owned: it is restored onto by an owner's
	// approval, and the seed that brings takes the place of its own.
	machine bool
	// own is the root seed it held before, nil where it held none, and now the
	// one it must hold.
	own, now []byte
}

const itsMessagingKeys = `{"x_priv":"mine"}`

func aGatedDeviceToRestoreOnto(t *testing.T, holds, archive string) *aGatedDevice {
	t.Helper()
	d := &aGatedDevice{aDevice: &aDevice{dir: t.TempDir(), archive: archive}, t: t, machine: holds == aMachinesOwn}
	d.gate = lockgate.NewSession(lockgate.OpenProfile(d.dir, "profile-a"), &lockgate.Gate{Mode: lockgate.ModePhone})
	d.must(d.gate.Found())
	switch holds {
	case aMachinesOwn:
		_, err := secureenclave.MakeThisMachinesOwnSeed(d.dir)
		d.must(err)
	case thePersonsOwn:
		_, err := secureenclave.StoreIdentityRootSeed(d.dir, d.restored())
		d.must(err)
	}
	if holds != noSeed {
		seed, err := secureenclave.LoadRootSeed(d.dir)
		d.must(err)
		d.own, d.now = seed, seed
	}
	d.must(keysetfiles.Files{DataDir: d.dir}.Put(keysetfiles.Keyset{Name: "EMine", Keys: []byte(itsMessagingKeys)}))
	d.opens(t)
	return d
}

func (d *aGatedDevice) must(err error) {
	d.t.Helper()
	if err != nil {
		d.t.Fatal(err)
	}
}

// restored is the root seed the restore brings.
func (d *aGatedDevice) restored() []byte {
	if d.machine {
		return bytes.Repeat([]byte{7}, 64)
	}
	payload, err := RestoreFromArchive(mustDecode(d.t, d.archive), OpenRequest{Mnemonic: testMnemonic})
	d.must(err)
	return bytes.Clone(payload.rootSeed())
}

// startsAgain is the device after its program stopped and started.
func (d *aGatedDevice) startsAgain() {
	d.t.Helper()
	d.must(d.gate.Reopen())
	d.starts(d.t)
	if d.machine {
		d.svc.Kind = devicekind.Machine
	}
}

func (d *aGatedDevice) changesItsSecretTo(secret string) {
	d.t.Helper()
	d.must(d.gate.ChangeSecret(d.secret, secret))
	d.secret = secret
}

// holdsItsSeed fails where the root seed stored is not the one it must hold, or
// does not open.
func (d *aGatedDevice) holdsItsSeed(when string) {
	d.t.Helper()
	seed, err := secureenclave.LoadRootSeed(d.dir)
	if d.now == nil {
		if !errors.Is(err, secureenclave.ErrNoRootSeed) {
			d.t.Fatalf("%s it holds a root seed, or cannot say: %v", when, err)
		}
	} else if err != nil || !bytes.Equal(seed, d.now) {
		d.t.Fatalf("%s it does not hold its root seed: %v", when, err)
	}
}

// restoreStops begins the restore, stops it at the place at (a machine's always
// after its seed), and answers its session.
func (d *aGatedDevice) restoreStops(at int) string {
	d.t.Helper()
	d.now = d.restored()
	if !d.machine {
		return d.stopsAt(d.t, at)
	}
	const id = "00000000-0000-4000-8000-000000000001"
	rec := &sessionRecord{Session: Session{ID: id, State: SessionActivating, FreshMachine: true,
		IdentityAID: testRecoveryAID, ApprovedTip: "Etip"}, Wrote: &whatTheRestoreWrote{Seed: seedMark(d.now)}}
	d.svc.sessions[id] = rec
	d.must(d.svc.writeSession(rec))
	d.must(d.svc.keepWhatTheImportReplaces(id, &checkedPayload{}))
	_, err := secureenclave.ReplaceThisMachinesSeedWithARestoredOne(d.dir, d.now, nil)
	d.must(err)
	return id
}

// abandons puts back what the restore replaced.
func (d *aGatedDevice) abandons(id string) error { return d.svc.Abandon(id) }

// finishes takes the restore to its end.
func (d *aGatedDevice) finishes(id string) error {
	if d.machine {
		return d.svc.endSessionBut(id) // as a recovery that finishes does
	}
	return d.activates(id)
}

const (
	noSeed        = "no seed"
	thePersonsOwn = "the seed the words make"
	aMachinesOwn  = "a machine's own seed"
)

// A restore waits while the identity secret is set, changed, changed again or
// removed, also between two tries to put it back, and is then abandoned or
// finished. After every step, and after a start that follows it, the root seed
// opens and is the right one: the restored one while the restore waits and once
// it is finished, the one the device held before once it is abandoned.
func TestTheRightRootSeedOpensWhateverTheSecretDoesWhileARestoreWaits(t *testing.T) {
	seedwraptest.ThisMachineHoldsAKeyPerProfile(t)
	t.Cleanup(lockgate.Install())
	archive := base64.StdEncoding.EncodeToString(buildTestArchive(t, testMnemonic, nil))
	for _, holds := range []string{noSeed, thePersonsOwn, aMachinesOwn} {
		stops := []int{afterItsSeed, beforeItsRotation}
		if holds == aMachinesOwn {
			stops = stops[:1] // the later one is a test of the server's, with its owner
		}
		for _, at := range stops {
			// The first is the secret before the restore begins.
			for _, secrets := range [][]string{{""}, {"", "one"}, {"", "one", "two"}, {"", "one", ""}, {"one", "two"}, {"one", ""}} {
				for _, end := range []string{"abandoned", "abandoned at the second try", "finished"} {
					for _, starts := range []bool{true, false} {
						if !starts && len(secrets) < 3 {
							continue // the longer ones do it without a start too
						}
						name := fmt.Sprintf("%s, stopped %s, secrets %q, %s, starts %t", holds, whereARecoveryStops[at].name, secrets, end, starts)
						t.Run(name, func(t *testing.T) {
							t.Parallel()
							d := aGatedDeviceToRestoreOnto(t, holds, archive)
							after := func(step string) {
								t.Helper()
								d.holdsItsSeed("after " + step)
								if starts {
									d.startsAgain()
									d.holdsItsSeed("after " + step + " and a start,")
								}
							}
							if secrets[0] != "" {
								d.changesItsSecretTo(secrets[0])
							}
							id := d.restoreStops(at)
							d.startsAgain()
							after("the restore stopped")
							if end == "abandoned at the second try" {
								d.svc.TheRestoreWasPutBack = func(string) { panic("stopped") }
								func() {
									defer func() { _ = recover() }()
									t.Fatal("the put-back did not stop: ", d.abandons(id))
								}()
								d.svc.TheRestoreWasPutBack = nil
								d.now = d.own
								after("a put-back that stopped")
							}
							for _, secret := range secrets[1:] {
								d.changesItsSecretTo(secret)
								after(fmt.Sprintf("the secret became %q", secret))
							}
							if end == "finished" {
								d.must(d.finishes(id))
							} else {
								d.must(d.abandons(id))
								d.now = d.own
							}
							after("it was " + end)
							if _, err := os.Stat(d.svc.beforeDir(id)); !os.IsNotExist(err) {
								t.Errorf("what it kept is still here: %v", err)
							}
							// And under the secret it has now, not only under the key in memory.
							d.must(d.gate.Lock())
							d.must(d.gate.Unlock(lockgate.ProviderResult{Profile: "profile-a", Level: authprovider.LevelVerified, Score: 80,
								At: time.Now(), Nonce: strings.Repeat("n", 16), Provider: authprovider.PlaceholderProvider}, d.secret))
							d.holdsItsSeed("after a log-in")
							if end != "finished" {
								k, found, err := keysetfiles.Files{DataDir: d.dir}.Get("EMine")
								if err != nil || !found || string(k.Keys) != itsMessagingKeys {
									t.Errorf("its own messaging keys do not open: found %v, %v", found, err)
								}
								if holds != aMachinesOwn {
									// The words are taken again.
									d.now = d.restored()
									_, err := secureenclave.StoreIdentityRootSeed(d.dir, d.now)
									d.must(err)
									d.holdsItsSeed("given its words again")
								}
							}
						})
					}
				}
			}
		}
	}
}

// A root seed kept under an earlier name of its profile's hardware key opens once
// it is put back, though the one in use moved to the key's new name meanwhile and
// the secret changed after that.
func TestAKeptSeedUnderAnEarlierHardwareKeyOpensOncePutBack(t *testing.T) {
	seedwraptest.ThisMachineHoldsAKeyPerProfile(t)
	t.Cleanup(lockgate.Install())
	archive := base64.StdEncoding.EncodeToString(buildTestArchive(t, testMnemonic, nil))
	for _, holds := range []string{thePersonsOwn, aMachinesOwn} {
		t.Run(holds, func(t *testing.T) {
			d := aGatedDeviceToRestoreOnto(t, holds, archive)
			id := d.restoreStops(afterItsSeed)
			d.gate = lockgate.NewSession(lockgate.OpenProfileOnceCalled(d.dir, "profile-b", "profile-a"), &lockgate.Gate{Mode: lockgate.ModePhone})
			d.startsAgain()
			keyOf := func(path string) string {
				raw, err := os.ReadFile(path)
				d.must(err)
				var env struct {
					Key string `json:"key"`
				}
				d.must(json.Unmarshal(raw, &env))
				return env.Key
			}
			kept := filepath.Join(d.svc.beforeDir(id), whereTheSeedIsKept)
			if keyOf(kept) != secureenclave.ProfileKeyName("test-seed-key", "profile-a") ||
				keyOf(filepath.Join(d.dir, "secureenclave", "root_seed.key")) != secureenclave.ProfileKeyName("test-seed-key", "profile-b") {
				t.Fatal("setup: the one kept and the one in use are not under the earlier and the later name")
			}
			d.changesItsSecretTo("one")
			d.must(d.abandons(id))
			d.now = d.own
			d.holdsItsSeed("once abandoned")
			d.startsAgain()
			d.holdsItsSeed("after a start")
		})
	}
}

// A file is put back before or after a change of the identity secret, never
// during one: that change would leave it under the key that goes.
func TestNothingIsPutBackDuringAChangeOfTheSecret(t *testing.T) {
	s := &Service{DataDir: t.TempDir()}
	rel := filepath.Join("secureenclave", "root_seed.key")
	at := filepath.Join(s.beforeDir("one"), whereTheSeedIsKept)
	if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(s.DataDir, "secureenclave"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(at, []byte("a root seed under the key that goes"), 0o600); err != nil {
		t.Fatal(err)
	}
	changed := secureenclave.KeepTheGateKey(s.DataDir)
	back := make(chan error, 1)
	go func() {
		back <- errors.Join(s.putTheFilesBack(s.beforeDir("one"), &whatTheImportReplaced{Existed: []string{rel}},
			func(string) bool { return true })...)
	}()
	select {
	case err := <-back:
		changed()
		t.Fatalf("it was put back during the change (%v)", err)
	case <-time.After(200 * time.Millisecond):
	}
	if err := os.WriteFile(at, []byte("a root seed under the new gate key"), 0o600); err != nil {
		t.Fatal(err)
	}
	changed()
	if err := <-back; err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(filepath.Join(s.DataDir, rel)); err != nil || string(raw) != "a root seed under the new gate key" {
		t.Errorf("put back: %q, %v", raw, err)
	}
}

// A root seed the restore brought is removed before or after a change of the
// identity secret, never during one, which would write it again.
func TestARestoredSeedIsNotRemovedDuringAChangeOfTheSecret(t *testing.T) {
	s := &Service{DataDir: t.TempDir()}
	rel := filepath.Join("secureenclave", "root_seed.key")
	at := filepath.Join(s.DataDir, rel)
	if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(at, []byte("a root seed under the key that goes"), 0o600); err != nil {
		t.Fatal(err)
	}
	changed := secureenclave.KeepTheGateKey(s.DataDir)
	gone := make(chan error, 1)
	go func() {
		gone <- errors.Join(s.putTheFilesBack(s.beforeDir("one"), &whatTheImportReplaced{Created: []string{rel}},
			func(string) bool { return true })...)
	}()
	select {
	case err := <-gone:
		changed()
		t.Fatalf("it was removed during the change (%v)", err)
	case <-time.After(200 * time.Millisecond):
	}
	if err := os.WriteFile(at, []byte("a root seed under the new gate key"), 0o600); err != nil {
		t.Fatal(err)
	}
	changed()
	if err := <-gone; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(at); !os.IsNotExist(err) {
		t.Errorf("the restored root seed is still here: %v", err)
	}
}
