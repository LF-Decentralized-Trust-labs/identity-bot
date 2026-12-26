package witness

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/internal/boundedread"
)

// copyOf is records as a copy of a log is served, and as it is decoded.
func copyOf(t *testing.T, records ...map[string]interface{}) (served []byte, got ServedCopy, err error) {
	t.Helper()
	served, err = json.Marshal(map[string]interface{}{"kel": records})
	if err != nil {
		t.Fatal(err)
	}
	return served, got, json.Unmarshal(served, &got)
}

// signedBy is an event of size bytes under n signatures.
func signedBy(size, n int) map[string]interface{} {
	sigs := make([]string, n)
	for i := range sigs {
		sigs[i] = strings.Repeat("A", 88)
	}
	return map[string]interface{}{
		"raw_bytes_b64": base64.StdEncoding.EncodeToString(make([]byte, size)), "cesr_signatures": sigs}
}

// Every log one key signs that fits under the limit for a key log is within
// the bound: the smallest event there is, as often as it fits.
func TestALogOfTheSmallestEventsIsReadUpToTheLimitOfAKeyLog(t *testing.T) {
	digest := "E" + strings.Repeat("A", 43)
	raw, err := keri.BuildInteraction(keri.InteractionInput{Prefix: digest, PriorSAID: digest, SN: 1})
	if err != nil {
		t.Fatal(err)
	}
	one := map[string]interface{}{
		"raw_bytes_b64": base64.StdEncoding.EncodeToString(raw), "cesr_signature": strings.Repeat("A", 86)}
	b, _ := json.Marshal(one)
	n := int(boundedread.OOBI) / (len(b) + 1)
	if n < maxCopySignatures*9/10 {
		t.Fatalf("only %d of the smallest events fit, so this is not at the bound of %d", n, maxCopySignatures)
	}
	log := make([]map[string]interface{}, n)
	for i := range log {
		log[i] = one
	}
	if _, got, err := copyOf(t, log...); err != nil || len(got.KEL) != n {
		t.Fatalf("read %d of %d events: %v", len(got.KEL), n, err)
	}
}

// The signatures on a whole copy are counted, its conflicting events included.
func TestTheSignaturesOnACopyAreBounded(t *testing.T) {
	half := maxCopySignatures / 2
	if _, _, err := copyOf(t, signedBy(300, half), signedBy(300, maxCopySignatures-half)); err != nil {
		t.Fatalf("a copy with %d signatures was refused: %v", maxCopySignatures, err)
	}
	if _, _, err := copyOf(t, signedBy(300, half), signedBy(300, maxCopySignatures-half+1)); !errors.Is(err, ErrTooMuchToCheck) {
		t.Fatalf("a copy with one signature more: %v", err)
	}
	b, _ := json.Marshal(map[string]interface{}{
		"kel":         []interface{}{signedBy(300, half)},
		"conflicting": []interface{}{signedBy(300, maxCopySignatures-half+1)}})
	if err := json.Unmarshal(b, new(ServedCopy)); !errors.Is(err, ErrTooMuchToCheck) {
		t.Fatalf("one signature more, on a conflicting event: %v", err)
	}
}

// What is checked under the signatures is counted too. The copy of up to
// boundedread.Document that asks for the most is read, and a longer event
// under as many signatures is not.
func TestTheBytesCheckedUnderSignaturesAreBounded(t *testing.T) {
	doc := int(boundedread.Document)
	n := doc / 2 / 91
	served, _, err := copyOf(t, signedBy(doc/2*3/4-150, n))
	if len(served) > doc || len(served) < doc*99/100 {
		t.Fatalf("the copy is %d bytes, not the %d it is to be", len(served), doc)
	}
	if err != nil {
		t.Fatalf("a copy of %d bytes was refused: %v", len(served), err)
	}
	size := int(maxCopyWork) / n
	if _, _, err := copyOf(t, signedBy(size-3, n)); err != nil {
		t.Fatalf("a copy at the bound was refused: %v", err)
	}
	if _, _, err := copyOf(t, signedBy(size+3, n)); !errors.Is(err, ErrTooMuchToCheck) {
		t.Fatalf("a copy past the bound: %v", err)
	}
}

// The records of a copy are counted, however small, and only what is read of a
// record is kept.
func TestTheRecordsOfACopyAreBounded(t *testing.T) {
	records := make([]map[string]interface{}, maxCopySignatures+1)
	for i := range records {
		records[i] = map[string]interface{}{}
	}
	if _, got, err := copyOf(t, records[1:]...); err != nil || len(got.KEL) != maxCopySignatures {
		t.Fatalf("read %d of %d records: %v", len(got.KEL), maxCopySignatures, err)
	}
	if _, _, err := copyOf(t, records...); !errors.Is(err, ErrTooMuchToCheck) {
		t.Fatalf("one record more: %v", err)
	}
	_, got, err := copyOf(t, map[string]interface{}{"d": "E1", "cesr_signatures": 5, "a": []int{1}, "witness_receipts": []interface{}{
		map[string]string{"witness": "B1", "cesr_signature": "s", "other": "x"}, map[string]string{}}})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(got.KEL); string(b) != `[{"d":"E1","witness_receipts":[{"cesr_signature":"s","witness":"B1"}]}]` {
		t.Fatalf("kept %s", b)
	}
}

// Nothing is built of a copy before its signatures hold.
func TestACopyIsBuiltIntoRecordsOnlyOnceItVerifies(t *testing.T) {
	l := longLog(t, 3)
	if got, why := VerifiedCopy(l.prefix, l.records); len(got) != 3 {
		t.Fatalf("a signed log is no copy: %s", why)
	}
	raw := mustRawOf(l.records[0])
	const parts = 50_000
	raw = append(raw[:len(raw)-1:len(raw)-1], `,"x":[`+strings.Repeat(`{"":0},`, parts)+`0]}`...)
	unsigned := []map[string]interface{}{record(raw, l.records[0]["cesr_signature"].(string))}
	if _, ok := drivers.RecordsFromVerifiedBytes(unsigned); !ok {
		t.Fatal("no records can be built of these bytes, so this shows nothing")
	}
	made := testing.AllocsPerRun(1, func() {
		if got, _ := VerifiedCopy(l.prefix, unsigned); got != nil {
			t.Fatal("bytes nobody signed are a copy")
		}
	})
	if made > parts/2 {
		t.Fatalf("%v allocations for a copy nobody signed", made)
	}
}

// A witness whose copy asks for more has given none.
func TestACopyThatAsksForTooMuchIsNotRead(t *testing.T) {
	b, _ := json.Marshal(map[string]interface{}{"kel": []interface{}{signedBy(300, maxCopySignatures+1)}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(b) }))
	defer srv.Close()
	if kel, _, err := FetchReplica(t.Context(), srv.Client(), srv.URL, "E1", nil); kel != nil || !errors.Is(err, ErrTooMuchToCheck) {
		t.Fatalf("read %d records: %v", len(kel), err)
	}
}
