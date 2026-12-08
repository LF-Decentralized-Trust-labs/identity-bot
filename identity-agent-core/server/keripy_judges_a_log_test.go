package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/drivers"
	"identity-agent-core/internal/contractcheck"

	keri "github.com/grapeid/keri-go"
)

// keripy judges, while the tests run, the logs an organisation's machine and
// its owners' devices make, through interop/verify_keripy.py (the judge
// TestKeripyJudges writes its cases for). A case here may also say keripy
// must refuse its last event, and that keripy plays one of the witnesses the
// inception names: it then checks every controller signature, the signing
// threshold and the prior next threshold, and waives only the count of other
// witnesses' receipts, which a log served by its machine does not carry.
//
// The interpreter is KERIPY_PYTHON where it is set (a virtual environment
// holding keri 1.3.6, see interop/README.md), else python3. Where neither
// holds keri 1.3.6 the check is skipped, or fails under
// IA_REQUIRE_INDEPENDENT_CHECK=1.

const keripyVersion = "1.3.6"

// The label set the judge expects of an organisation's logs (its
// EXPECTED_ORGANISATION).
const organisationCases = "organisation"

// The label set of the one case TestAMachineIsReplacedThroughARealWitnessAndTheOwnersPhone
// writes (the judge's EXPECTED_SUPERSEDING).
const organisationSuperseding = "organisation-superseding"

// keriGoAloneRefuses is the set of logs keri-go refuses and keripy 1.3.6
// accepts: judged as accepted, so a keripy that starts refusing one shows here.
const keriGoAloneRefuses = "keri-go-alone-refuses"

// anEvent is one event's bytes and every controller signature on it.
type anEvent = drivers.SignedEventBytes

// theLogServed is a log as kelToPresent serves it.
func theLogServed(t *testing.T, kel []map[string]interface{}) []anEvent {
	t.Helper()
	out := make([]anEvent, 0, len(kel))
	for _, rec := range kel {
		raw, _ := rec["raw_bytes_b64"].(string)
		var sigs []string
		switch s := rec["cesr_signatures"].(type) {
		case []string:
			sigs = s
		case []interface{}:
			for _, v := range s {
				sigs = append(sigs, v.(string))
			}
		}
		if raw == "" || len(sigs) == 0 {
			t.Fatalf("an event is served without its bytes or signatures: %v", rec)
		}
		out = append(out, anEvent{RawB64: raw, Sigs: sigs})
	}
	return out
}

// anEventOf is raw with the signatures sigs.
func anEventOf(raw []byte, sigs ...string) anEvent {
	return anEvent{RawB64: base64.StdEncoding.EncodeToString(raw), Sigs: sigs}
}

// then is log followed by more, leaving log as it was.
func then(log []anEvent, more ...anEvent) []anEvent {
	return append(append([]anEvent(nil), log...), more...)
}

// aJudgedCase is a case judged as part of a named set: keripy must end at
// its last event, or, where Refused, must not.
type aJudgedCase struct {
	keripyCase
	// Refused says keripy must not end at Event: a log somebody might send
	// that the rules say nobody can make.
	Refused bool `json:"refused,omitempty"`
	// JudgeIsAWitness has keripy play one of the witnesses the inception
	// names, for a log that carries no receipts.
	JudgeIsAWitness bool `json:"judge_is_a_witness,omitempty"`
}

// anOrganisationsCase is the log as a case for the judge: keripy must end at
// its last event, or, where refused, must not. The witness service judges it
// first, and must agree.
func anOrganisationsCase(t *testing.T, label, why string, log []anEvent, refused bool) aJudgedCase {
	t.Helper()
	messages, err := drivers.LogMessages(log)
	if err != nil {
		t.Fatalf("%s: the log cannot be framed: %v", label, err)
	}
	last, _ := base64.StdEncoding.DecodeString(log[len(log)-1].RawB64)
	theWitnessServiceJudges(t, label, log, refused)
	return aJudgedCase{keripyCase: keripyCase{Label: label, Why: why, Event: b64s(last), Stream: b64s(joined(messages))},
		Refused: refused, JudgeIsAWitness: true}
}

// theWitnessServiceJudges gives log, event by event, to a witness service of
// this core's, as a controller sends it, and fails unless the service takes
// every event (or, where refused, every event but the last, which it must
// not take).
func theWitnessServiceJudges(t *testing.T, label string, log []anEvent, refused bool) {
	t.Helper()
	w := startPeer(t, "witness")
	first := parsedEvent(t, log[0].RawB64)
	w.willWitnessFor(t, first.Identifier)
	for i, e := range log {
		_, err := w.svc.ReceiveSignedEvent(first.Identifier, rawOf(t, e.RawB64), e.Sigs)
		last := i == len(log)-1
		switch {
		case err != nil && !(last && refused):
			t.Errorf("%s: the witness service refused event %d: %v", label, i, err)
			return
		case err == nil && last && refused:
			t.Errorf("%s: the witness service took an event the rules say nobody can make", label)
		}
	}
}

// withSignaturesAt is e keeping only its signatures at the given indexes of
// the keys in force.
func withSignaturesAt(t *testing.T, e anEvent, indexes ...int) anEvent {
	t.Helper()
	out := anEvent{RawB64: e.RawB64}
	for _, s := range e.Sigs {
		sig, err := keri.ParseIndexedSignature(s)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range indexes {
			if sig.At.Index == i {
				out.Sigs = append(out.Sigs, s)
			}
		}
	}
	if len(out.Sigs) != len(indexes) {
		t.Fatalf("the event has no signature at each of %v: %v", indexes, e.Sigs)
	}
	return out
}

// signedAtPlace is key's signature over raw at place at.
func signedAtPlace(t *testing.T, key ed25519.PrivateKey, raw []byte, at keri.SignaturePlace) string {
	t.Helper()
	sig, err := keri.EncodeIndexedSignature(ed25519.Sign(key, raw), at)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// keripyPython is an interpreter that imports keri 1.3.6, or "" and why not.
func keripyPython() (string, string) {
	py := os.Getenv("KERIPY_PYTHON")
	if py == "" {
		var err error
		if py, err = exec.LookPath("python3"); err != nil {
			return "", "python3 is not installed"
		}
	}
	out, err := exec.Command(py, "-I", "-c", "import importlib.metadata as m, keri.core.eventing; print(m.version('keri'))").Output()
	if err != nil {
		return "", py + " cannot import keri: make a virtual environment with keri " + keripyVersion +
			" (interop/README.md) and set KERIPY_PYTHON to its python"
	}
	if got := strings.TrimSpace(string(out)); got != keripyVersion {
		return "", py + " has keri " + got + ", and the judge is written against keri " + keripyVersion +
			": set KERIPY_PYTHON to an interpreter that has it"
	}
	return py, ""
}

// keripyJudges has the judge judge the cases as the set named, and fails
// unless keripy makes of each what it says.
func keripyJudges(t *testing.T, set string, cases []aJudgedCase) {
	t.Helper()
	py, why := keripyPython()
	if py == "" {
		contractcheck.Unavailable(t, why)
		return
	}
	theJudgeJudges(t, py, set, cases)
}

// keripyAlsoJudges is keripyJudges in a test that proves more than this:
// where keripy is not installed it says so and the test carries on, unless
// IA_REQUIRE_INDEPENDENT_CHECK=1.
func keripyAlsoJudges(t *testing.T, set string, cases []aJudgedCase) {
	t.Helper()
	py, why := keripyPython()
	if py == "" {
		if os.Getenv("IA_REQUIRE_INDEPENDENT_CHECK") == "1" {
			t.Fatal(why + ", and IA_REQUIRE_INDEPENDENT_CHECK=1 requires the independent check to run")
		}
		t.Log("keripy did not judge this log: " + why)
		return
	}
	theJudgeJudges(t, py, set, cases)
}

func theJudgeJudges(t *testing.T, py, set string, cases []aJudgedCase) {
	t.Helper()
	body, err := json.MarshalIndent(map[string]any{"set": set, "cases": cases}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cases.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(py, "-I", "../interop/verify_keripy.py", path).CombinedOutput()
	if err != nil {
		t.Fatalf("keripy judges otherwise:\n%s", out)
	}
	t.Logf("keripy's judgement:\n%s", out)
}
