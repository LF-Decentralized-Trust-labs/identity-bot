package server

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/relay/relaytest"
	"identity-agent-core/secureenclave"
)

// theSameDeviceStartedAgain stops s and starts a new core of the same kind on
// its data directory, as a device does after an update.
func theSameDeviceStartedAgain(t *testing.T, rl *relaytest.Relay, s *CoreServer) *CoreServer {
	t.Helper()
	s.Stop()
	again, err := New(Config{DataDir: s.DataDir, Port: 0, EntityType: "individual", LocalOwnerSecret: testOwnerSecret,
		DeviceKind: devicekind.PersonsDevice})
	if err != nil {
		t.Fatal(err)
	}
	again.relayTLS, again.relayClient = rl.TLS(), rl.Client()
	t.Cleanup(again.Stop)
	if err := again.Start(); err != nil {
		t.Fatal(err)
	}
	return again
}

// A person's device whose core already holds the 24 words that make its seed,
// and whose seed an earlier version recorded only as a phrase's, or did not
// record, backs up after it starts again. Twelve words held, or words that do
// not make the seed, change nothing.
func TestADeviceThatAlreadyHoldsItsTwentyFourWordsBacksUpAfterItStartsAgain(t *testing.T) {
	const twelve = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	for _, c := range []struct {
		name    string
		held    string
		origin  string
		backsUp bool
	}{
		{"its 24 words, recorded as a phrase's", sealTestMnemonic, secureenclave.SeedFromPhrase, true},
		{"its 24 words, not recorded", sealTestMnemonic, "", true},
		{"twelve words", twelve, secureenclave.SeedFromPhrase, false},
		{"other 24 words", otherPhrase, secureenclave.SeedFromPhrase, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			rl := aPhonesWorld(t)
			phone := aStartedDevice(t, rl)
			if w := handsOverTheSeed(t, phone, thePhrasesSeed(t)); w.Code != http.StatusCreated {
				t.Fatalf("handover: %d %s", w.Code, w.Body)
			}
			if code, out := commitsAFoundingSignedWith(t, phone, thePhrasesSeed(t)); code != http.StatusCreated {
				t.Fatalf("founding: %d %v", code, out)
			}
			// As an earlier version left it: the words held as they were
			// given then, and the record as it wrote it.
			if err := secureenclave.StoreRecoveryPhrase(phone.DataDir, []byte(c.held)); err != nil {
				t.Fatal(err)
			}
			if c.origin == "" {
				if err := os.Remove(filepath.Join(phone.DataDir, "secureenclave", "root_seed.origin")); err != nil {
					t.Fatal(err)
				}
			} else {
				recordsWhereTheSeedCameFromAs(t, phone, c.origin)
			}
			again := theSameDeviceStartedAgain(t, rl, phone)
			if !c.backsUp {
				notCalledBackedUp(t, again, c.name)
				if got := theRecordOfWhereTheSeedCameFrom(t, again); got == secureenclave.SeedFromATwentyFourWordPhrase {
					t.Fatalf("%s held made the record %q", c.name, got)
				}
				return
			}
			if st := backupStatusAtTheDevice(t, again); st.NotBackedUp != nil {
				t.Fatalf("started again holding its 24 words, it is not backed up: %+v", st.NotBackedUp)
			}
			if got := theRecordOfWhereTheSeedCameFrom(t, again); got != secureenclave.SeedFromATwentyFourWordPhrase {
				t.Fatalf("the record is %q", got)
			}
			raw, _ := theCopyKeptOnTheDevice(t, again, "kept.iab")
			if _, _, err := backup.OpenArchive(raw, backup.OpenRequest{Mnemonic: sealTestMnemonic}); err != nil {
				t.Fatalf("its 24 words do not open the backup written: %v", err)
			}
		})
	}
}
