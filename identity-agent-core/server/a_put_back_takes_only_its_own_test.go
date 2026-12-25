package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/backup"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/witness"
)

// asks sends s one request from the person at this computer.
func asks(s *CoreServer, method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local(method, path, body))
	return w
}

// aBegunRecovery begins the recovery of archive on device, which stops before
// its rotation, and answers its session.
func aBegunRecovery(t *testing.T, device *CoreServer, archive []byte) (sess recovery.Session, goesOn func()) {
	t.Helper()
	goesOn = stopsBeforeItsRotation(device)
	if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code == http.StatusOK {
		t.Fatal("the recovery finished without its rotation")
	}
	return theOnlySession(t, device), goesOn
}

// keptAsideWhile takes the session id's file and what it kept off the disk
// while do runs, as if another recovery ran without knowing of it, and brings
// them back. change may alter the file.
func keptAsideWhile(t *testing.T, device *CoreServer, id string, change func(saved map[string]any), do func()) {
	t.Helper()
	dir := filepath.Join(device.DataDir, "recovery_sessions")
	aside := t.TempDir()
	for _, name := range []string{id + ".json", id + ".before"} {
		if err := os.Rename(filepath.Join(dir, name), filepath.Join(aside, name)); err != nil {
			t.Fatal(err)
		}
	}
	restartsItsRecoveryService(device)
	do()
	raw, err := os.ReadFile(filepath.Join(aside, id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(saved)
	}
	raw, _ = json.Marshal(saved)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, id+".json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(aside, id+".before"), filepath.Join(dir, id+".before")); err != nil {
		t.Fatal(err)
	}
	restartsItsRecoveryService(device)
}

// asAnEarlierVersionSavedIt is a session's file without what the restore wrote.
func asAnEarlierVersionSavedIt(saved map[string]any) { delete(saved, "wrote") }

// whatItHolds is the identity, its key log and the root seed device holds.
func whatItHolds(t *testing.T, device *CoreServer) string {
	t.Helper()
	id, err := device.DataStore.GetIdentity()
	if err != nil {
		t.Fatal(err)
	}
	out := ""
	if id != nil {
		events, err := device.DataStore.GetEvents(id.AID)
		if err != nil {
			t.Fatal(err)
		}
		out = id.AID
		for _, ev := range events {
			out += "\n" + ev.EventJSON
		}
	}
	seed, _ := secureenclave.LoadRootSeed(device.DataDir)
	return out + "\n" + base64.StdEncoding.EncodeToString(seed)
}

// While a recovery has begun and not ended, nothing else brings an identity or
// a root seed onto the device, and each refusal says so by one code. Once it is
// abandoned the device takes a recovery again.
func TestNothingElseBringsAnIdentityWhileARecoveryIsUnderWay(t *testing.T) {
	archive, device, _, _ := aRecoveryWithTwoWitnesses(t)
	device.recoveryService()
	opening, _ := json.Marshal(map[string]any{"archive_b64": base64.StdEncoding.EncodeToString(archive), "mnemonic": sealTestMnemonic})
	w := asks(device, "POST", "/api/recovery/start", string(opening))
	var waiting recovery.Session
	if err := json.Unmarshal(w.Body.Bytes(), &waiting); w.Code != http.StatusCreated || err != nil {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	goesOn := stopsBeforeItsRotation(device)
	if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code == http.StatusOK {
		t.Fatal("the recovery finished without its rotation")
	}
	begun := ""
	for _, sess := range device.recoveryService().InProgress() {
		if sess.ID != waiting.ID {
			begun = sess.ID
		}
	}
	goesOn()
	holds := whatItHolds(t, device)
	finishing, _ := json.Marshal(map[string]any{"mnemonic": sealTestMnemonic})
	seed := `{"seed_b64":"` + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 64)) + `"}`
	refused := func(when string) {
		t.Helper()
		for path, body := range map[string]string{
			"/api/recovery/start":                                string(opening),
			"/api/recovery/sessions/" + waiting.ID + "/activate": string(finishing),
			"/api/keystore/root-seed":                            seed,
			"/api/inception":                                     `{"public_key":"DA","next_public_key":"DB"}`,
			"/api/hybrid-inception":                              `{}`,
			"/api/events/prepare":                                `{"t":"icp"}`,
		} {
			if w := asks(device, "POST", path, body); w.Code != http.StatusConflict ||
				codeOfTheAnswer(w) != recovery.CodeAnotherRecoveryIsUnderWay || !strings.Contains(w.Body.String(), "abandon it") {
				t.Errorf("%s, %s answered %d %s", when, path, w.Code, w.Body)
			}
		}
		if now := whatItHolds(t, device); now != holds {
			t.Errorf("%s, what the device holds changed", when)
		}
	}
	refused("begun")
	restartsItsRecoveryService(device)
	refused("begun, after a restart")

	if w := abandonsOnceItWaits(t, device, begun); w.Code != http.StatusOK {
		t.Fatalf("the recovery is not abandoned: %d %s", w.Code, w.Body)
	}
	theStoreIsEmpty(t, device)
	if w := asks(device, "POST", "/api/recovery/sessions/"+waiting.ID+"/activate", string(finishing)); w.Code != http.StatusOK {
		t.Fatalf("the other recovery does not finish: %d %s", w.Code, w.Body)
	}
}

// An earlier recovery is asked to be abandoned on a device where a later one is
// live, as devices that ran an earlier version hold them. It is refused and
// changes nothing, whether or not its session says what it wrote; it is then
// cancelled, or activated to its end, and the live identity stays.
func TestAnEarlierRecoveryIsNotPutBackOverALaterOne(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"saved with what it wrote":                           nil,
		"saved by an earlier version":                        asAnEarlierVersionSavedIt,
		"stopped in its import, saved by an earlier version": stoppedInItsImport,
	} {
		t.Run(name, func(t *testing.T) {
			archive, device, _, _ := aRecoveryWithTwoWitnesses(t)
			earlier, goesOn := aBegunRecovery(t, device, archive)
			goesOn()
			keptAsideWhile(t, device, earlier.ID, change, func() {
				if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code != http.StatusOK {
					t.Fatalf("the later recovery: %d %s", w.Code, w.Body)
				}
			})
			holds := whatItHolds(t, device)
			if w := abandonsOnceItWaits(t, device, earlier.ID); w.Code != http.StatusConflict {
				t.Errorf("the earlier recovery was abandoned: %d %s", w.Code, w.Body)
			}
			if whatItHolds(t, device) != holds {
				t.Fatal("an abandon that was refused changed what the device holds")
			}
			// Either way out is open, and keeps the live identity: finished, the
			// earlier one may add its own rotation to the log.
			if w := asks(device, "POST", "/api/recovery/sessions/"+earlier.ID+"/cancel", ""); w.Code != http.StatusOK {
				if w := activateAgain(t, device, sealTestMnemonic); w.Code != http.StatusOK {
					t.Errorf("the earlier recovery neither cancels nor finishes: %d %s", w.Code, w.Body)
				}
			}
			log, seed := holds[:strings.LastIndex(holds, "\n")], holds[strings.LastIndex(holds, "\n"):]
			if now := whatItHolds(t, device); !strings.HasPrefix(now, log) || !strings.HasSuffix(now, seed) {
				t.Error("ending the earlier recovery took something of what the device holds")
			}
			if left, _ := os.ReadDir(filepath.Join(device.DataDir, "recovery_sessions")); len(left) != 0 {
				t.Errorf("left of the earlier recovery: %v", left)
			}
		})
	}
}

// An earlier recovery is not put back over an identity founded since, nor over
// a root seed handed over since.
func TestAnEarlierRecoveryIsNotPutBackOverWhatCameSince(t *testing.T) {
	root := bytes.Repeat([]byte{7}, 64)
	for name, since := range map[string]func(t *testing.T, device *CoreServer){
		"a founded identity": func(t *testing.T, device *CoreServer) {
			if _, err := secureenclave.StoreIdentityRootSeed(device.DataDir, root); err != nil {
				t.Fatal(err)
			}
			foundsNaming(t, device, root, 0, nil)
		},
		"a root seed": func(t *testing.T, device *CoreServer) {
			if _, err := secureenclave.StoreIdentityRootSeed(device.DataDir, root); err != nil {
				t.Fatal(err)
			}
		},
	} {
		for saved, change := range map[string]func(map[string]any){"now": nil, "by an earlier version": asAnEarlierVersionSavedIt} {
			t.Run(name+", saved "+saved, func(t *testing.T) {
				archive, device, _, _ := aRecoveryWithTwoWitnesses(t)
				earlier, _ := aBegunRecovery(t, device, archive)
				aid := device.thisIdentityAgentsIdentifier()
				// As a put-back that was not recorded as finished leaves it.
				before := filepath.Join(device.DataDir, "recovery_sessions", earlier.ID+".before", "identity.db")
				if err := device.DataStore.(interface{ PutBack(string) error }).PutBack(before); err != nil {
					t.Fatal(err)
				}
				if e, ok := device.KeriDriver.(interface{ Forget(string) }); ok {
					e.Forget(aid)
				}
				if err := os.Remove(filepath.Join(device.DataDir, "secureenclave", "root_seed.key")); err != nil {
					t.Fatal(err)
				}
				keptAsideWhile(t, device, earlier.ID, change, func() { since(t, device) })
				holds := whatItHolds(t, device)
				if w := abandonsOnceItWaits(t, device, earlier.ID); w.Code != http.StatusConflict {
					t.Errorf("abandoned: %d %s", w.Code, w.Body)
				}
				if whatItHolds(t, device) != holds {
					t.Fatal("an abandon that was refused changed what the device holds")
				}
				if w := asks(device, "POST", "/api/recovery/sessions/"+earlier.ID+"/cancel", ""); w.Code != http.StatusOK {
					t.Errorf("it is not cancelled: %d %s", w.Code, w.Body)
				}
				if whatItHolds(t, device) != holds {
					t.Error("a cancel changed what the device holds")
				}
			})
		}
	}
}

// A recovery saved by an earlier version is abandoned where the device holds
// just what it left: before its rotation is asked for, and after.
func TestARecoverySavedByAnEarlierVersionIsStillAbandoned(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"its rotation was begun": asAnEarlierVersionSavedIt,
		"its rotation was not begun": func(saved map[string]any) {
			asAnEarlierVersionSavedIt(saved)
			delete(saved["session"].(map[string]any), "rotate_from")
		},
	} {
		t.Run(name, func(t *testing.T) {
			archive, device, _, _ := aRecoveryWithTwoWitnesses(t)
			sess, _ := aBegunRecovery(t, device, archive)
			if sess.RotateFrom == "" || sess.ArchiveEvents == 0 {
				t.Fatalf("the session names no tip or no events, so this proves nothing: %+v", sess)
			}
			keptAsideWhile(t, device, sess.ID, change, func() {})
			if w := abandonsOnceItWaits(t, device, sess.ID); w.Code != http.StatusOK {
				t.Fatalf("it is not abandoned: %d %s", w.Code, w.Body)
			}
			theStoreIsEmpty(t, device)
		})
	}
}

// A recovery that has begun is not cancelled where it can be put back, and what
// it wrote is recorded without the seed.
func TestARecoveryThatCanBePutBackIsNotCancelled(t *testing.T) {
	archive, device, _, _ := aRecoveryWithTwoWitnesses(t)
	sess, _ := aBegunRecovery(t, device, archive)
	if w := asks(device, "POST", "/api/recovery/sessions/"+sess.ID+"/cancel", ""); w.Code == http.StatusOK {
		t.Fatalf("cancelled: %s", w.Body)
	}
	raw, err := os.ReadFile(filepath.Join(device.DataDir, "recovery_sessions", sess.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	seed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"wrote":{"seed":"`)) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(seed))) {
		t.Fatal("the session does not say what it wrote, or holds the seed")
	}
	if w := asks(device, "GET", "/api/recovery/sessions", ""); strings.Contains(w.Body.String(), `"wrote"`) {
		t.Fatal("what a restore wrote is answered to a caller")
	}
}

// theFirstWayOut asks for the things a person can ask of the recovery id, in order, and
// answers the first that is taken, "" where none is.
func theFirstWayOut(t *testing.T, device *CoreServer, id string, ways ...string) string {
	t.Helper()
	finishing, _ := json.Marshal(map[string]any{"mnemonic": sealTestMnemonic})
	for _, way := range ways {
		w := asks(device, "POST", "/api/recovery/sessions/"+id+"/"+way, string(finishing))
		if w.Code == http.StatusOK {
			return way
		}
		t.Logf("%s: %d %s", way, w.Code, w.Body)
	}
	return ""
}

// twoBegun is a device that holds two recoveries of one backup that have
// begun, as an earlier version saved them, each stopped as its function says.
func twoBegun(t *testing.T, first, second func(*CoreServer)) (device *CoreServer, archive []byte, a, b recovery.Session) {
	t.Helper()
	archive, device, _, _ = aRecoveryWithTwoWitnesses(t)
	stops := func(how func(*CoreServer)) recovery.Session {
		how(device)
		if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code == http.StatusOK {
			t.Fatal("the recovery finished")
		}
		return theOnlySession(t, device)
	}
	a = stops(first)
	keptAsideWhile(t, device, a.ID, asAnEarlierVersionSavedIt, func() {
		b = stops(second)
		changesTheSaved(t, device, b.ID, asAnEarlierVersionSavedIt)
	})
	if n := len(device.recoveryService().InProgress()); n != 2 {
		t.Fatalf("%d recoveries are held", n)
	}
	return device, archive, a, b
}

// changesTheSaved alters the file of the session id.
func changesTheSaved(t *testing.T, device *CoreServer, id string, change func(map[string]any)) {
	t.Helper()
	path := filepath.Join(device.DataDir, "recovery_sessions", id+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	change(saved)
	raw, _ = json.Marshal(saved)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func beforeItsRotation(device *CoreServer) { stopsBeforeItsRotation(device) }

func waitingForItsReceipts(device *CoreServer) {
	device.recoveryService().RotationReceipted = func(string) (bool, string, error) { return false, "not yet", nil }
}

// Two recoveries that wait for the receipts of their rotations do not keep each
// other from ending: whichever finishes ends both, and its identity is live.
func TestTwoBegunRecoveriesDoNotKeepEachOtherFromEnding(t *testing.T) {
	device, _, a, _ := twoBegun(t, waitingForItsReceipts, waitingForItsReceipts)
	if way := theFirstWayOut(t, device, a.ID, "abandon", "cancel", "activate"); way != "activate" {
		t.Fatalf("the way out is %q", way)
	}
	if n := len(device.recoveryService().InProgress()); n != 0 {
		t.Fatalf("%d recoveries are left", n)
	}
	if !strings.Contains(whatItHolds(t, device), `"t":"rot"`) {
		t.Error("the identity is live without its recovery rotation")
	}
}

// A recovery whose identity another's put-back took says so when it is asked to
// go on.
func TestARecoveryWhoseIdentityIsGoneSaysSo(t *testing.T) {
	device, _, a, b := twoBegun(t, beforeItsRotation, beforeItsRotation)
	if w := abandonsOnceItWaits(t, device, a.ID); w.Code != http.StatusOK {
		t.Fatalf("not abandoned: %d %s", w.Code, w.Body)
	}
	w := activateAgain(t, device, sealTestMnemonic)
	if w.Code == http.StatusOK || !strings.Contains(w.Body.String(), "cancel this recovery") || strings.Contains(w.Body.String(), "%!") {
		t.Fatalf("answered %d %s", w.Code, w.Body)
	}
	if theFirstWayOut(t, device, b.ID, "cancel") == "" {
		t.Fatal("it is not cancelled")
	}
}

// A recovery that stopped before it wrote anything is ended, by either name,
// and the device takes another.
func TestARecoveryThatWroteNothingIsEnded(t *testing.T) {
	for _, way := range []string{"abandon", "cancel"} {
		t.Run(way, func(t *testing.T) {
			archive, device, _, _ := aRecoveryWithTwoWitnesses(t)
			opening, _ := json.Marshal(map[string]any{"archive_b64": base64.StdEncoding.EncodeToString(archive), "mnemonic": sealTestMnemonic})
			var sess recovery.Session
			_ = json.Unmarshal(asks(device, "POST", "/api/recovery/start", string(opening)).Body.Bytes(), &sess)
			// A file where the folder of what is kept goes, as on a full disk.
			inTheWay := filepath.Join(device.DataDir, "recovery_sessions", sess.ID+".before")
			if err := os.WriteFile(inTheWay, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if theFirstWayOut(t, device, sess.ID, "activate") != "" {
				t.Fatal("it finished")
			}
			if err := os.Remove(inTheWay); err != nil {
				t.Fatal(err)
			}
			restartsItsRecoveryService(device)
			if theFirstWayOut(t, device, sess.ID, way) == "" {
				t.Fatal("it is not ended")
			}
			theStoreIsEmpty(t, device)
			if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code != http.StatusOK {
				t.Fatalf("another recovery: %d %s", w.Code, w.Body)
			}
		})
	}
}

// A cancel never leaves a restored identity live without its recovery rotation:
// it is refused, says to activate again, and that finishes it.
func TestACancelLeavesNoIdentityWithoutItsRotation(t *testing.T) {
	archive, device, _, _ := aRecoveryWithTwoWitnesses(t)
	sess, _ := aBegunRecovery(t, device, archive)
	keptAsideWhile(t, device, sess.ID, stoppedInItsImport, func() {})
	if w := abandonsOnceItWaits(t, device, sess.ID); w.Code != http.StatusConflict {
		t.Fatalf("abandoned, which cannot be told to take only its own: %d %s", w.Code, w.Body)
	}
	if w := asks(device, "POST", "/api/recovery/sessions/"+sess.ID+"/cancel", ""); w.Code == http.StatusOK ||
		!strings.Contains(w.Body.String(), "activate it again to finish it") {
		t.Fatalf("cancelled: %d %s", w.Code, w.Body)
	}
	if !device.aRecoveryIsNotYetLive() {
		t.Error("the recovery counts as live")
	}
	if w := activateAgain(t, device, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("it is not finished: %d %s", w.Code, w.Body)
	}
}

// stoppedInItsImport is a session's file as a stop in its import leaves it,
// saved by an earlier version.
func stoppedInItsImport(saved map[string]any) {
	asAnEarlierVersionSavedIt(saved)
	sess := saved["session"].(map[string]any)
	delete(sess, "stage")
	delete(sess, "archive_events")
	delete(sess, "rotate_from")
}

// stopsInItsImport begins the recovery of archive on device, which stops with
// the identity recorded and its session not yet saying so.
func stopsInItsImport(t *testing.T, device *CoreServer, archive []byte) recovery.Session {
	t.Helper()
	svc := device.recoveryService()
	changed := svc.TheRootSeedChanged
	path, keeps := "", []byte(nil)
	svc.TheRootSeedChanged = func() {
		changed()
		path = filepath.Join(device.DataDir, "recovery_sessions", theOnlySession(t, device).ID+".json")
		keeps, _ = os.ReadFile(path)
		_ = os.Remove(path)
		_ = os.Mkdir(path, 0o700)
	}
	if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code == http.StatusOK || device.thisIdentityAgentsIdentifier() == "" {
		t.Fatalf("it did not stop with the identity recorded: %d %s", w.Code, w.Body)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, keeps, 0o600); err != nil {
		t.Fatal(err)
	}
	restartsItsRecoveryService(device)
	sess := theOnlySession(t, device)
	if sess.Stage != "" {
		t.Fatalf("its session says %q, so this proves nothing", sess.Stage)
	}
	return sess
}

// A recovery that has begun is ended by whoever may abandon it: another caller
// is refused, whatever its state. One that has not begun is stopped as before.
func TestABegunRecoveryIsEndedByItsOwnerOnly(t *testing.T) {
	archive, device, _, _ := aRecoveryWithTwoWitnesses(t)
	sess, _ := aBegunRecovery(t, device, archive)
	r := httptest.NewRequest("POST", "/api/recovery/sessions/"+sess.ID+"/cancel", nil)
	route := chi.NewRouteContext()
	route.URLParams.Add("id", sess.ID)
	w := httptest.NewRecorder()
	device.handleRecoveryCancel(w, r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, route)))
	if w.Code != http.StatusForbidden {
		t.Fatalf("somebody else is answered %d %s", w.Code, w.Body)
	}
}

// A recovery an earlier version stopped in its import is abandoned once it was
// asked to go on, also where none of the identity's witnesses can be found, and
// the device takes another.
func TestARecoveryWhoseWitnessesAreNotFoundIsAbandoned(t *testing.T) {
	archive, device, _, _ := aRecoveryWithTwoWitnesses(t)
	sess := stopsInItsImport(t, device, archive)
	changesTheSaved(t, device, sess.ID, asAnEarlierVersionSavedIt)
	restartsItsRecoveryService(device)
	usesTheBootstrapPool(t, func() []witness.BootstrapWitness { return nil })
	if way := theFirstWayOut(t, device, sess.ID, "activate", "cancel", "abandon"); way != "abandon" {
		t.Fatalf("the way out is %q", way)
	}
	theStoreIsEmpty(t, device)
	opening, _ := json.Marshal(map[string]any{"archive_b64": base64.StdEncoding.EncodeToString(archive), "mnemonic": sealTestMnemonic})
	if w := asks(device, "POST", "/api/recovery/start", string(opening)); w.Code != http.StatusCreated {
		t.Errorf("another recovery: %d %s", w.Code, w.Body)
	}
}

// The root seed a recovery stored, handed over again while it waits, is
// answered as unchanged.
func TestTheSameRootSeedIsUnchangedWhileARecoveryIsUnderWay(t *testing.T) {
	archive, device, _, _ := aRecoveryWithTwoWitnesses(t)
	aBegunRecovery(t, device, archive)
	seed, err := secureenclave.LoadRootSeed(device.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	w := asks(device, "POST", "/api/keystore/root-seed", `{"seed_b64":"`+base64.StdEncoding.EncodeToString(seed)+`"}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "unchanged") {
		t.Fatalf("answered %d %s", w.Code, w.Body)
	}
}
