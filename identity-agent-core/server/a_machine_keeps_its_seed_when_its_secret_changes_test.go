package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"identity-agent-core/devicekind"
	"identity-agent-core/lockgate"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// A machine that waits to be owned and changes its secret while an identity is
// being restored onto it holds its own root seed again once that restore is
// abandoned, now and after a start, under the secret it has then.
func TestAMachineThatChangedItsSecretKeepsItsSeedOnceARestoreIsAbandoned(t *testing.T) {
	for _, changed := range []bool{false, true} {
		name := "the secret unchanged"
		if changed {
			name = "the secret changed"
		}
		t.Run(name, func(t *testing.T) {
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
			asked := make(chan struct{})
			var once sync.Once
			machine.recoveryService().RotateRestored = func(string, recovery.RotateWith) (*recovery.RotationResult, error) {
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
			if changed {
				// Asked now it is refused. One begun before the restore goes on.
				if rec := changesItsSecret(machine); rec.Code != http.StatusServiceUnavailable {
					t.Fatalf("a change of the secret answers %d %s", rec.Code, rec.Body)
				}
				if err := machine.lock.sess.ChangeSecret("", "correct horse battery"); err != nil {
					t.Fatalf("the secret was not changed: %v", err)
				}
				if now, err := secureenclave.LoadRootSeed(machine.DataDir); err != nil || !bytes.Equal(now, restored) {
					t.Fatalf("the seed in use is no longer the restored identity's: %v", err)
				}
			}
			var rec *httptest.ResponseRecorder
			afterAPass(t, "the restore was abandoned", func() bool {
				rec = w.ownerCalls(t, "POST", "/api/recovery/sessions/"+recovery.SessionIDFor(id)+"/abandon")
				return rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "being activated")
			})
			if rec.Code != http.StatusOK {
				t.Fatalf("not abandoned: %d %s", rec.Code, rec.Body)
			}
			if state, c := w.settledLive(t, id); state != restoreStateRefused {
				t.Fatalf("the restore ended %s (%s)", state, c)
			}
			holdsItsOwn := func(when string, s *CoreServer) {
				if now, err := secureenclave.LoadRootSeed(s.DataDir); err != nil || !bytes.Equal(now, made.seed) {
					t.Errorf("%s the machine does not hold its own root seed (%v)", when, err)
				}
				if !s.Vault.HasService("kept-by-the-machine") {
					t.Errorf("%s the machine cannot open what it kept in its vault", when)
				}
			}
			holdsItsOwn("once abandoned", machine)
			machine.Stop()
			again, err := New(Config{DataDir: machine.DataDir, EntityType: "individual", LocalOwnerSecret: testOwnerSecret, DeviceKind: devicekind.Machine})
			if err != nil {
				t.Fatalf("it does not start again: %v", err)
			}
			t.Cleanup(func() { stopsForReal(again) })
			holdsItsOwn("after a start", again)
		})
	}
}

func inTheDatabaseOf(t *testing.T, s *CoreServer, statement string) {
	t.Helper()
	if _, err := s.DataStore.(*store.SQLiteStore).DB().Exec(statement); err != nil {
		t.Fatal(err)
	}
}

func changesItsSecret(s *CoreServer) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(rec, local(http.MethodPut, lockSecretPath, `{"new":"correct horse battery"}`))
	return rec
}

// A person's device that holds its root seed, recovers that person's identity by
// the same words and changes its secret meanwhile holds its seed once the
// recovery is abandoned, also where the secret changes once part of it is put
// back.
func TestADeviceThatChangedItsSecretKeepsItsSeedOnceARecoveryIsAbandoned(t *testing.T) {
	for _, changed := range []string{"never", "before the abandon", "part-way through the abandon"} {
		t.Run(changed, func(t *testing.T) {
			updatesAreKept(t)
			rl := aPhonesWorld(t)
			t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
			bob := startPeer(t, "bob")
			old := aStartedDevice(t, rl)
			if w := handsOver(t, old); w.Code != http.StatusCreated {
				t.Fatalf("handoff: %d %s", w.Code, w.Body)
			}
			aPersonsWitnessedIdentityOn(t, old, bob)
			archive, _ := theCopyKeptOnTheDevice(t, old, "kept.iab")

			before := thisPlatformGOOS
			thisPlatformGOOS = "ios"
			fresh := aStartedDevice(t, rl)
			thisPlatformGOOS = before
			if fresh.lock == nil || fresh.lock.sess.State() != lockgate.StateOpen {
				t.Fatal("the device has no open gate, so this proves nothing")
			}
			if w := handsOver(t, fresh); w.Code != http.StatusCreated {
				t.Fatalf("handoff: %d %s", w.Code, w.Body)
			}
			its, err := secureenclave.LoadRootSeed(fresh.DataDir)
			if err != nil {
				t.Fatal(err)
			}
			pointTheBootstrapPoolAt(t, bob.witnessKey, frontOf(t, bob).url)
			stopsBeforeItsRotation(fresh)
			if w := restoreThrough(t, fresh, archive, sealTestMnemonic); w.Code == http.StatusOK {
				t.Fatal("the recovery finished without its rotation")
			}
			id := theOnlySession(t, fresh).ID
			if changed == "part-way through the abandon" {
				inTheDatabaseOf(t, fresh, `CREATE TRIGGER stops BEFORE DELETE ON identity BEGIN SELECT RAISE(ABORT, 'stopped'); END`)
				if w := abandons(t, fresh, id, local); w.Code != http.StatusInternalServerError {
					t.Fatalf("the put-back did not fail: %d %s", w.Code, w.Body)
				}
				inTheDatabaseOf(t, fresh, `DROP TRIGGER stops`)
			}
			if changed != "never" {
				if rec := changesItsSecret(fresh); rec.Code != http.StatusOK {
					t.Fatalf("the secret was not changed: %d %s", rec.Code, rec.Body)
				}
			}
			if w := abandons(t, fresh, id, local); w.Code != http.StatusOK {
				t.Fatalf("not abandoned: %d %s", w.Code, w.Body)
			}
			if now, err := secureenclave.LoadRootSeed(fresh.DataDir); err != nil || !bytes.Equal(now, its) {
				t.Errorf("the device does not hold its own root seed (%v)", err)
			}
		})
	}
}
