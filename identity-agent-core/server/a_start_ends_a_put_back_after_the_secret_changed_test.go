package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/authprovider"
	"identity-agent-core/devicekind"
	"identity-agent-core/keysetfiles"
	"identity-agent-core/lockgate"
	"identity-agent-core/recovery"
	"identity-agent-core/relay/relaytest"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// changesItsSecret sets the first of these two.
const itsSecret, itsNextSecret = "correct horse battery", "another secret than that"

var seedsFile = filepath.Join("secureenclave", "root_seed.key")

// whileOneFileIsPutBack adds the two stops inside the put-back of the file at rel:
// it is written, and its copy is not set aside yet, or is.
func (d *disks) whileOneFileIsPutBack(t *testing.T, name, rel string) {
	t.Helper()
	copyOf := func(dir string) (kept, setAside string) {
		at := keptBy(t, dir)
		sum := sha256.Sum256([]byte("files/" + filepath.ToSlash(rel)))
		return filepath.Join(at, "files", rel), filepath.Join(at, "back", hex.EncodeToString(sum[:]))
	}
	if _, aside := copyOf(d.at["put-back: the files written"]); !isThere(aside) {
		t.Fatalf("a copy of %s is not set aside where this test has it", name)
	}
	written := func(dir string) {
		kept, _ := copyOf(dir)
		raw, err := os.ReadFile(kept)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, rel), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	marked := d.at["put-back: no file written"]
	d.also(t, "put-back: "+name+" written", marked, written)
	d.also(t, "put-back: "+name+" written and its copy set aside", marked, func(dir string) {
		written(dir)
		kept, aside := copyOf(dir)
		if err := os.MkdirAll(filepath.Dir(aside), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(kept, aside); err != nil {
			t.Fatal(err)
		}
	})
}

// beforeTheAbandon is the disk of a recovery that was imported and that nobody abandoned
// yet. It is none of the steps of the abandon (disks.points).
const beforeTheAbandon = "before the abandon"

// aRecoveryAbandonedAtEachStep is a recovery on a person's device that held its
// root seed (its) and messaging keys of its own, abandoned once the secret had
// changed, with the disk at every step of that abandon that touches the seed or
// the key the messaging keys are under. The device is a phone, whose identity is
// under a gate, for as long as the test runs.
func aRecoveryAbandonedAtEachStep(t *testing.T) (r *anImportedRecovery, its []byte, stops *disks) {
	t.Helper()
	before := thisPlatformGOOS
	t.Cleanup(func() { thisPlatformGOOS = before })
	stops = &disks{}
	r = aRecoveryImportedAndNotRotatedOn(t, func(t *testing.T, rl *relaytest.Relay) *CoreServer {
		thisPlatformGOOS = "ios" // its identity is under a gate, here and at each start below
		s := aStartedDevice(t, rl)
		if s.lock == nil || s.lock.sess.State() != lockgate.StateOpen {
			t.Fatal("the device has no open gate, so this proves nothing")
		}
		if w := handsOver(t, s); w.Code != http.StatusCreated {
			t.Fatalf("handoff: %d %s", w.Code, w.Body)
		}
		if err := (keysetfiles.Files{DataDir: s.DataDir}).Put(keysetfiles.Keyset{Name: "EMine", Keys: []byte(`{"x_priv":"mine"}`)}); err != nil {
			t.Fatal(err)
		}
		var err error
		if its, err = secureenclave.LoadRootSeed(s.DataDir); err != nil {
			t.Fatal(err)
		}
		return s
	})
	if rec := changesItsSecret(r.device); rec.Code != http.StatusOK { // to itsSecret
		t.Fatalf("the secret was not changed: %d %s", rec.Code, rec.Body)
	}
	stops.at = map[string]string{beforeTheAbandon: diskOf(t, r.device.DataDir)}
	stops.eachStep(t, r.device.recoveryService(), r.device.DataDir, func() bool { return true })
	if w := abandons(t, r.device, r.id, local); w.Code != http.StatusOK {
		t.Fatalf("not abandoned: %d %s", w.Code, w.Body)
	}
	r.device.Stop()

	stops.whileOneFileIsPutBack(t, "the seed", seedsFile)
	stops.whileOneFileIsPutBack(t, "the messaging keys' key", keysetfiles.DeviceKeyFile)
	if len(stops.points) < 8 {
		t.Fatalf("stopped at %q", stops.points)
	}
	return r, its, stops
}

// holdsWhatWasIts fails unless the device on dir holds its own root seed and its
// messaging keys, and both open.
func holdsWhatWasIts(t *testing.T, dir string, its []byte, when string) {
	t.Helper()
	if now, err := secureenclave.LoadRootSeed(dir); err != nil || !bytes.Equal(now, its) {
		t.Errorf("%s it does not hold its own root seed: %v", when, err)
	}
	if k, found, err := (keysetfiles.Files{DataDir: dir}).Get("EMine"); err != nil || !found || string(k.Keys) != `{"x_priv":"mine"}` {
		t.Errorf("%s its messaging keys do not open: found %v, %v", when, found, err)
	}
}

// nothingOfTheRecoveryIsLeft fails where s holds an identity or a recovery.
func nothingOfTheRecoveryIsLeft(t *testing.T, s *CoreServer) {
	t.Helper()
	if left, err := os.ReadDir(filepath.Join(s.DataDir, "recovery_sessions")); err != nil || len(left) != 0 {
		t.Errorf("of the recovery %v is left, %v", left, err)
	}
	if held, err := s.DataStore.GetIdentity(); err != nil || held != nil {
		t.Errorf("it holds %+v, %v", held, err)
	}
}

// A person's device holds its root seed and messaging keys of its own when it
// recovers their identity. The secret changes while the recovery waits, and the
// device stops at any step of the abandon that touches the seed or the key the
// messaging keys are under. The next start ends, and both open under the secret
// of then. So they do where the secret changes again after that stop, and the
// device stops a second time.
func TestAStartEndsAPutBackAfterTheSecretChanged(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	nonces := 0
	// ends starts the device on dir and looks at what it holds.
	ends := func(t *testing.T, dir, secret string, before func(*CoreServer)) {
		t.Helper()
		s := starts(t, dir, devicekind.PersonsDevice, func(s *CoreServer) {
			s.relayTLS, s.relayClient = r.rl.TLS(), r.rl.Client()
			if before != nil {
				before(s)
			}
		})
		holdsWhatWasIts(t, dir, its, "once started")
		nothingOfTheRecoveryIsLeft(t, s)
		// Under the secret itself, and not only the key a start finds open.
		s.Stop()
		if err := s.lock.sess.Lock(); err != nil {
			t.Fatal(err)
		}
		nonces++
		if err := s.lock.sess.Unlock(lockgate.ProviderResult{Profile: s.lock.sess.P.ID(), Level: authprovider.LevelVerified, Score: 80, At: time.Now(),
			Nonce: strings.Repeat("n", 16+nonces), Provider: authprovider.PlaceholderProvider}, secret); err != nil {
			t.Fatalf("it does not open under the secret of now: %v", err)
		}
		holdsWhatWasIts(t, dir, its, "after a log-in")
	}
	for _, point := range stops.points {
		t.Run(point, func(t *testing.T) {
			ends(t, diskOf(t, stops.at[point]), itsSecret, nil)

			// Its put-back is not finished yet when the secret changes again.
			dir := diskOf(t, stops.at[point])
			waits, err := New(Config{DataDir: dir, EntityType: "individual", LocalOwnerSecret: testOwnerSecret, DeviceKind: devicekind.PersonsDevice})
			if err != nil {
				t.Fatal(err)
			}
			if err := waits.lock.sess.ChangeSecret(itsSecret, itsNextSecret); err != nil {
				t.Fatal(err)
			}
			stopsForReal(waits)
			var second disks
			ends(t, dir, itsNextSecret, func(s *CoreServer) {
				second.eachStep(t, s.recoveryService(), dir, func() bool { return true })
			})
			if len(second.points) == 0 {
				t.Fatal("the start put nothing back, so the second stop proves nothing")
			}
			for _, again := range second.points {
				t.Run("the secret changed, then "+again, func(t *testing.T) { ends(t, second.at[again], itsNextSecret, nil) })
			}
		})
	}
}

// A machine that waits to be owned made a root seed of its own, and the identity
// restored onto it has another. The secret changes, as where a change was begun
// just before the restore, and the machine stops while an owner's abandon puts the
// seed back. The next start ends, and the machine holds its own seed, not the
// restored one, also where the secret changed again after that stop.
func TestAStartPutsAMachinesOwnSeedBackAfterTheSecretChanged(t *testing.T) {
	updatesAreKept(t)
	rl := aPhonesWorld(t)
	w := aCheckOfABackup(t)
	before := thisPlatformGOOS
	thisPlatformGOOS = "windows" // a computer whose identity is under a gate
	machine, made := aMachineThatStartedAndOfferedItself(t, rl)
	thisPlatformGOOS = before
	if machine.lock == nil || machine.lock.sess.State() != lockgate.StateOpen {
		t.Fatal("the machine has no open gate, so this proves nothing")
	}
	w.onto(t, machine)
	w.founded.srv.Close()
	svc := machine.recoveryService()
	var stops disks
	var puttingBack atomic.Bool
	stops.eachStep(t, svc, machine.DataDir, puttingBack.Load)
	asked := make(chan struct{})
	var once sync.Once
	svc.RotateRestored = func(string, recovery.RotateWith) (*recovery.RotationResult, error) {
		once.Do(func() { close(asked) })
		return nil, &recovery.ErrWaitingForWitnesses{}
	}
	w.told(t, store.ExchangeKindRestoreIdentity)
	approved, id := w.begun(t)
	w.approveRestore(t, approved, false)
	select {
	case <-asked:
	case <-time.After(30 * time.Second):
		t.Fatal("the restore did not reach its rotation")
	}
	restored, err := secureenclave.LoadRootSeed(machine.DataDir)
	if err != nil || bytes.Equal(restored, made.seed) {
		t.Fatalf("the restored root seed is not in use: %v", err)
	}
	if err := machine.lock.sess.ChangeSecret("", itsSecret); err != nil { // the request is refused by now
		t.Fatal(err)
	}
	puttingBack.Store(true)
	var rec *httptest.ResponseRecorder
	afterAPass(t, "the restore was abandoned", func() bool {
		rec = w.ownerCalls(t, "POST", "/api/recovery/sessions/"+recovery.SessionIDFor(id)+"/abandon")
		return rec.Code != http.StatusConflict
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("not abandoned: %d %s", rec.Code, rec.Body)
	}
	if state, c := w.settledLive(t, id); state != restoreStateRefused {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
	machine.Stop()
	stops.whileOneFileIsPutBack(t, "the seed", seedsFile)

	for point, inUse := range map[string][]byte{
		"put-back: no file written":                         restored,
		"put-back: the seed written":                        made.seed,
		"put-back: the seed written and its copy set aside": made.seed,
		"put-back: the files written":                       made.seed,
	} {
		for _, again := range []bool{false, true} {
			name := point
			if again {
				name += ", and the secret changed again"
			}
			t.Run(name, func(t *testing.T) {
				dir := diskOf(t, stops.at[point])
				stopped, err := New(Config{DataDir: dir, EntityType: "individual", LocalOwnerSecret: testOwnerSecret, DeviceKind: devicekind.Machine})
				if err != nil {
					t.Fatal(err)
				}
				if again {
					if err := stopped.lock.sess.ChangeSecret(itsSecret, itsNextSecret); err != nil {
						t.Fatal(err)
					}
				}
				if now, err := secureenclave.LoadRootSeed(dir); err != nil || !bytes.Equal(now, inUse) {
					t.Fatalf("where it stopped it does not hold the seed this case is about: %v", err)
				}
				stopsForReal(stopped)

				s := starts(t, dir, devicekind.Machine, func(s *CoreServer) { s.relayTLS, s.relayClient = rl.TLS(), rl.Client() })
				now, err := secureenclave.LoadRootSeed(dir)
				if err != nil || !bytes.Equal(now, made.seed) {
					t.Errorf("it does not hold its own root seed: the restored one %t, %v", bytes.Equal(now, restored), err)
				}
				if !s.Vault.HasService("kept-by-the-machine") {
					t.Error("it cannot open what it kept in its vault")
				}
				theRelaySessionIsOn(t, s, made.enrolment.AID, "once started")
				if left, err := os.ReadDir(filepath.Join(dir, "recovery_sessions")); err != nil || len(left) != 0 {
					t.Errorf("of the restore %v is left, %v", left, err)
				}
				if held, err := s.DataStore.GetIdentity(); err != nil || held != nil {
					t.Errorf("it holds %+v, %v", held, err)
				}
				if ex, err := s.DataStore.FoundingExchange(id); err != nil || ex.State != restoreStateRefused {
					t.Errorf("the exchange ended %+v, %v", ex, err)
				}
			})
		}
	}

	// The seed in use is gone, or is what damage left, and the copy cannot be read at
	// one start. The machine makes itself no other seed then, and the next start puts
	// its own back.
	const allIsBack = "put-back: the database written" // and no identity is held
	t.Run("no seed in use, and the recovery's session unreadable at one start", func(t *testing.T) {
		dir := diskOf(t, stops.at[allIsBack])
		at := filepath.Join(dir, seedsFile)
		if err := os.Remove(at); err != nil {
			t.Fatal(err)
		}
		readable := cannotBeRead(t, filepath.Join(dir, "recovery_sessions", recovery.SessionIDFor(id)+".json"))
		on := func() *CoreServer {
			return starts(t, dir, devicekind.Machine, func(s *CoreServer) { s.relayTLS, s.relayClient = rl.TLS(), rl.Client() })
		}
		s := on()
		if isThere(at) {
			t.Error("it made itself another root seed")
		}
		s.Stop()
		readable()
		on()
		if now, err := secureenclave.LoadRootSeed(dir); err != nil || !bytes.Equal(now, made.seed) {
			t.Errorf("the next start does not put its own seed back: %v", err)
		}
	})
	for name, inUse := range map[string][]byte{isMissing: nil, isDamaged: []byte("damaged"), isAnother: anotherSeed, allIsBack: nil} {
		t.Run("the seed in use "+name+", and its copy unreadable at one start", func(t *testing.T) {
			dir := diskOf(t, stops.at["put-back: no file written"])
			copied := filepath.Join(keptBy(t, dir), "files", seedsFile)
			if name == allIsBack {
				dir = diskOf(t, stops.at[allIsBack])
				copied = whereTheSeedIsSetAside(t, dir)
			}
			readable := cannotBeRead(t, copied)
			at := filepath.Join(dir, seedsFile)
			err := os.Remove(at)
			if inUse != nil {
				err = os.WriteFile(at, inUse, 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			on := func() *CoreServer {
				return starts(t, dir, devicekind.Machine, func(s *CoreServer) { s.relayTLS, s.relayClient = rl.TLS(), rl.Client() })
			}
			s := on()
			if inUse == nil && isThere(at) || !s.aPutBackIsUnfinished() {
				t.Errorf("it made a root seed %t, and the put-back is unfinished %t", isThere(at), s.aPutBackIsUnfinished())
			}
			s.Stop()
			readable()
			s = on()
			if now, err := secureenclave.LoadRootSeed(dir); err != nil || !bytes.Equal(now, made.seed) || s.aPutBackIsUnfinished() {
				t.Errorf("the next start leaves it unfinished %t, and its own seed is not in use: %v", s.aPutBackIsUnfinished(), err)
			}
		})
	}
}

func isThere(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
