package server

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// aCheckWorld is an Identity Agent founded by an exchange on a machine, its
// owner's device, a signed archive the machine made, and a fresh machine,
// reached at its own origin, that has been told nothing yet.
type aCheckWorld struct {
	machine, owner, fresh *CoreServer
	freshSrv              *httptest.Server
	ownerSeed             []byte
	aid, ownerAID         string
	archive               []byte
}

func aCheckOfABackup(t *testing.T) *aCheckWorld {
	t.Helper()
	aMachineThatMayFound(t)
	w := &aCheckWorld{}
	m, _, ownerSeed := aMachineFoundedByExchangeWithItsOwner(t, &w.owner)
	w.machine, w.ownerSeed = m.CoreServer, ownerSeed
	w.aid = w.machine.thisIdentityAgentsIdentifier()
	x, err := w.owner.ownerIdentityOf(w.aid)
	if err != nil {
		t.Fatal(err)
	}
	w.ownerAID = x.AID
	w.archive = aScheduledArchive(t, w.machine, ownerSeed)

	w.fresh = aFreshMachineKeepingThePool(t)
	if _, err := ensureRootSeed(w.fresh.DataDir); err != nil {
		t.Fatal(err)
	}
	w.freshSrv = httptest.NewServer(w.fresh.buildRouter())
	t.Cleanup(w.freshSrv.Close)

	w.owner.localOwnerSecret = testOwnerSecret
	stub := make([]byte, secureenclave.MeasurementSize)
	for i := range stub {
		stub[i] = stubBoxMeasurement
	}
	w.owner.MinimumTCB = map[string]secureenclave.ReportedTCB{hex.EncodeToString(stub): {}}
	prev := restoreWitnessRetry
	restoreWitnessRetry = 50 * time.Millisecond
	t.Cleanup(func() { restoreWitnessRetry = prev })
	return w
}

// call sends a request to r and decodes its JSON answer.
func callRestore(t *testing.T, h http.Handler, req *http.Request) (int, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func jsonOf(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

// told is whoever set the fresh machine up telling it to expect a check.
func (w *aCheckWorld) told(t *testing.T, kind string) int {
	t.Helper()
	code, _ := callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/provisioning/expect",
		strings.NewReader(jsonOf(map[string]string{"claim_token": "tok-check", "owner_aid": w.ownerAID,
			"expect": kind, "identifier": w.aid, "origin": w.freshSrv.URL}))))
	return code
}

// begun is the carrier handing the fresh machine the archive; it answers the
// code to show.
func (w *aCheckWorld) begun(t *testing.T) (string, string) {
	t.Helper()
	code, out := callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/restore/begin",
		strings.NewReader(jsonOf(map[string]string{"claim_token": "tok-check", "archive_b64": base64.StdEncoding.EncodeToString(w.archive)}))))
	if code != http.StatusCreated {
		t.Fatalf("begin: %d %v", code, out)
	}
	return out["code"].(string), out["offer"].(map[string]any)["exchange_id"].(string)
}

// looked is the owner's device reading the code.
func (w *aCheckWorld) looked(t *testing.T, code string) (int, map[string]any) {
	t.Helper()
	return callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/look", jsonOf(map[string]string{"code": code})))
}

// status is the fresh machine's answer about an exchange, as anybody asks.
func (w *aCheckWorld) status(t *testing.T, id string) (string, string) {
	t.Helper()
	_, out := callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("GET", "/api/restore/exchanges/"+id+"?nonce=n1", nil))
	var fields map[string]string
	_ = json.Unmarshal([]byte(out["answer"].(string)), &fields)
	return fields["state"], fields["code"]
}

func (w *aCheckWorld) settled(t *testing.T, id string) (string, string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if state, code := w.status(t, id); state != restoreStateOpening {
			return state, code
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the check did not settle")
	return "", ""
}

// An owner's device checks a backup on a fresh machine through the real routes:
// the fresh machine is told to expect a check, the carrier hands it the
// archive, the device reads the code, checks the machine and the archive and
// shows what it will approve, approves, and the fresh machine opens the
// archive with the key the device sealed, checks it restores, answers passed,
// keeps nothing of the identity, and is spent. The device records the archive's
// date only once the machine answered passed.
func TestAnOwnersDeviceChecksABackupOnAFreshMachine(t *testing.T) {
	w := aCheckOfABackup(t)
	if code := w.told(t, store.ExchangeKindBackupCheck); code != http.StatusOK {
		t.Fatalf("expect: %d", code)
	}
	code, id := w.begun(t)

	status, consent := w.looked(t, code)
	if status != http.StatusOK {
		t.Fatalf("the device refused the check: %d %v", status, consent)
	}
	if consent["purpose"] != restoreRoleCheck || consent["identifier"] != w.aid || consent["machine_origin"] != w.freshSrv.URL ||
		len(consent["match_number"].(string)) != 6 {
		t.Fatalf("the consent does not say what will happen: %v", consent)
	}
	if w.owner.newestArchiveSeen(w.aid) != "" {
		t.Fatal("the device recorded the archive's date before the machine answered")
	}

	st, out := callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/approve", jsonOf(map[string]string{"look_id": consent["look_id"].(string)})))
	if st != http.StatusAccepted {
		t.Fatalf("the machine did not take the approval: %d %v", st, out)
	}
	if state, code := w.settled(t, id); state != restoreStatePassed {
		t.Fatalf("the check ended %s (%s)", state, code)
	}
	st, out = callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/outcome", jsonOf(map[string]string{"exchange_id": id})))
	if st != http.StatusOK || out["state"] != restoreStatePassed {
		t.Fatalf("the device was not told the check passed: %d %v", st, out)
	}
	var m backup.Manifest
	arch, _ := backup.DecodeArchive(w.archive)
	m = arch.Manifest
	if got := w.owner.newestArchiveSeen(w.aid); got != m.CreatedAt {
		t.Fatalf("the device recorded %q, want the archive's %q", got, m.CreatedAt)
	}

	// Nothing of the identity is on the fresh machine, and it is spent.
	if id, _ := w.fresh.DataStore.GetIdentity(); id != nil {
		t.Fatalf("a check run kept an identity: %+v", id)
	}
	if code := w.told(t, store.ExchangeKindBackupCheck); code != http.StatusConflict {
		t.Fatalf("a spent machine was told again: %d", code)
	}
}

// Only a correct approval by the expected owner identity moves an exchange:
// an approval with a changed field, or none at all, is answered with a code and
// leaves it offered.
func TestABadApprovalLeavesTheExchangeOffered(t *testing.T) {
	w := aCheckOfABackup(t)
	w.told(t, store.ExchangeKindBackupCheck)
	_, id := w.begun(t)
	for name, body := range map[string]string{
		"no approvals":  jsonOf(map[string]any{"exchange_id": id, "approvals": []any{}}),
		"two approvals": jsonOf(map[string]any{"exchange_id": id, "approvals": []any{map[string]any{}, map[string]any{}}}),
		"not one form":  jsonOf(map[string]any{"exchange_id": id, "approvals": []any{map[string]any{"text": `{"b":"1", "a":"2"}`}}}),
	} {
		st, out := callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/restore/approve", strings.NewReader(body)))
		if st == http.StatusAccepted || out["code"] == nil {
			t.Fatalf("%s: %d %v", name, st, out)
		}
		if state, _ := w.status(t, id); state != restoreStateOffered {
			t.Fatalf("%s moved the exchange to %s", name, state)
		}
	}
}

// A machine told to expect a check is not founded and takes no recovery
// phrase; and the same expectation asked again is held, not refused.
func TestAMachineToldToExpectACheckIsNeitherFoundedNorRestoredByAPhrase(t *testing.T) {
	w := aCheckOfABackup(t)
	if code := w.told(t, store.ExchangeKindBackupCheck); code != http.StatusOK {
		t.Fatalf("expect: %d", code)
	}
	if code := w.told(t, store.ExchangeKindBackupCheck); code != http.StatusOK {
		t.Fatalf("the same expectation again: %d", code)
	}
	st, _ := callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/provisioning/expect",
		strings.NewReader(jsonOf(map[string]string{"claim_token": "other", "owner_aid": w.ownerAID}))))
	if st != http.StatusConflict {
		t.Fatalf("a founding expectation was taken beside a restore one: %d", st)
	}
	st, _ = callRestore(t, w.fresh.buildRouter(), local("POST", "/api/recovery/start",
		jsonOf(map[string]string{"mnemonic": sealTestMnemonic, "archive_b64": base64.StdEncoding.EncodeToString(w.archive)})))
	if st != http.StatusConflict {
		t.Fatalf("a recovery phrase was taken on a machine told to expect a restore by approval: %d", st)
	}
}

// A decline signed by the expected owner identity ends the exchange refused
// with its code; a cancel with the claim token ends it expired.
func TestADeclineAndACancelEndTheExchange(t *testing.T) {
	w := aCheckOfABackup(t)
	w.told(t, store.ExchangeKindBackupCheck)
	code, id := w.begun(t)
	_, consent := w.looked(t, code)
	st, out := callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/decline", jsonOf(map[string]string{"look_id": consent["look_id"].(string)})))
	if st != http.StatusOK {
		t.Fatalf("decline: %d %v", st, out)
	}
	if state, c := w.status(t, id); state != restoreStateRefused || c != "declined" {
		t.Fatalf("after a decline the exchange is %s (%s)", state, c)
	}

	_, id = w.begun(t)
	st, _ = callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/restore/cancel",
		strings.NewReader(jsonOf(map[string]string{"claim_token": "tok-check", "exchange_id": id}))))
	if st != http.StatusOK {
		t.Fatalf("cancel: %d", st)
	}
	if state, _ := w.status(t, id); state != restoreStateExpired {
		t.Fatalf("after a cancel the exchange is %s", state)
	}
}

// The device refuses, with the contract's code and before releasing anything,
// a machine whose firmware level its list sets no minimum for, software it has
// not accepted, and an archive whose identity signature does not check.
func TestTheDeviceRefusesBeforeItReleasesAnything(t *testing.T) {
	w := aCheckOfABackup(t)
	w.told(t, store.ExchangeKindBackupCheck)
	code, _ := w.begun(t)

	floors := w.owner.MinimumTCB
	w.owner.MinimumTCB = nil
	if st, out := w.looked(t, code); st != http.StatusUnprocessableEntity || out["code"] != "tcb_policy_missing" {
		t.Fatalf("no minimum firmware level: %d %v", st, out)
	}
	w.owner.MinimumTCB = floors

	accepted := w.owner.AcceptedMeasurements
	w.owner.AcceptedMeasurements = [][]byte{make([]byte, secureenclave.MeasurementSize)}
	if st, out := w.looked(t, code); st != http.StatusUnprocessableEntity || out["code"] != "measurement_not_accepted" {
		t.Fatalf("software not accepted: %d %v", st, out)
	}
	w.owner.AcceptedMeasurements = accepted

	// An archive whose identity signature is changed: the device finds it.
	arch, _ := backup.DecodeArchive(w.archive)
	sig := []byte(arch.Manifest.IdentitySigs[0])
	sig[20] ^= 1
	arch.Manifest.IdentitySigs[0] = string(sig)
	w.archive, _ = backup.EncodeArchive(arch)
	_, _ = callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/restore/cancel",
		strings.NewReader(jsonOf(map[string]string{"claim_token": "tok-check", "exchange_id": codeExchange(t, code)}))))
	code, _ = w.begun(t)
	if st, out := w.looked(t, code); st != http.StatusUnprocessableEntity || out["code"] != "identity_signature_invalid" {
		t.Fatalf("a changed identity signature: %d %v", st, out)
	}
}

func codeExchange(t *testing.T, code string) string {
	t.Helper()
	_, x, err := readRestoreCode(code)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

// An approval signed correctly but naming a tip of the identity's log its
// witnesses do not hold is accepted as an approval and then refused by the
// machine's own reading of the witnesses: the check ends refused, wiped, and
// the machine keeps nothing.
func TestTheMachineReadsTheWitnessesItselfAndRefusesAnotherTip(t *testing.T) {
	w := aCheckOfABackup(t)
	w.told(t, store.ExchangeKindBackupCheck)
	code, id := w.begun(t)
	st, consent := w.looked(t, code)
	if st != http.StatusOK {
		t.Fatalf("look: %d %v", st, consent)
	}
	look := w.owner.takeLook(consent["look_id"].(string))
	look.witnessed.SAID = "EAnEventTheWitnessesDoNotHold000000000000000"
	body, err := w.owner.sealAndSign(look)
	if err != nil {
		t.Fatal(err)
	}
	if st, out := callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/restore/approve", strings.NewReader(jsonOf(body)))); st != http.StatusAccepted {
		t.Fatalf("a correctly signed approval was not taken: %d %v", st, out)
	}
	if state, c := w.settled(t, id); state != restoreStateRefused || c != "log_not_as_approved" {
		t.Fatalf("the check ended %s (%s)", state, c)
	}
	if id, _ := w.fresh.DataStore.GetIdentity(); id != nil {
		t.Fatal("a refused check kept an identity")
	}
}

// A restart ends a restore exchange it interrupted: its restore key was in
// memory only. One not yet approved ends expired, and the machine is told as
// before; its scratch place is erased.
func TestARestartEndsAnInterruptedExchange(t *testing.T) {
	w := aCheckOfABackup(t)
	w.told(t, store.ExchangeKindBackupCheck)
	_, id := w.begun(t)
	restoreRunsOf.Delete(w.fresh)
	w.fresh.endRestoreExchangesLeftByARestart()
	if state, _ := w.status(t, id); state != restoreStateExpired {
		t.Fatalf("after a restart the exchange is %s", state)
	}
	if _, err := w.fresh.DataStore.LiveExchange(); err == nil {
		t.Fatal("an exchange a restart interrupted is still live")
	}
}
