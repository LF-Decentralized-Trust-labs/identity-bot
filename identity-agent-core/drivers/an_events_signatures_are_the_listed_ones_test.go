package drivers_test

import (
	"encoding/base64"
	"testing"

	"identity-agent-core/drivers"
	"identity-agent-core/drivers/signedlog"
)

// Bytes sent as an event are one event and nothing after it, so the signatures
// it is judged by are the ones listed for it. A log kept here is read as it was
// kept.
func TestAnEventsSignaturesAreTheListedOnes(t *testing.T) {
	log := signedlog.Incept(t, signedlog.NewKeys(t, 2)).Interact(`a "}" and a "{" in its text`).Rotate()
	raw, sig := log.Raws[1], log.Sigs[1]
	message := log.Messages()[1]
	b64 := base64.StdEncoding.EncodeToString

	// sent is the log with after written behind its second event.
	sent := func(after string) ([]drivers.SignedEventBytes, []map[string]interface{}) {
		var events []drivers.SignedEventBytes
		var records []map[string]interface{}
		for i, r := range log.Raws {
			bytes := append([]byte(nil), r...)
			if i == 1 {
				bytes = append(bytes, after...)
			}
			events = append(events, drivers.SignedEventBytes{RawB64: b64(bytes), Sigs: []string{log.Sigs[i]}})
			records = append(records, map[string]interface{}{"raw_bytes_b64": b64(bytes), "cesr_signature": log.Sigs[i]})
		}
		return events, records
	}
	read := func(after string) map[string]error {
		bytes := append(append([]byte(nil), raw...), after...)
		events, records := sent(after)
		indexed, err := drivers.IndexedSignatures([]string{sig}, 1)
		if err != nil {
			t.Fatal(err)
		}
		_, err1 := drivers.SignedMessage(bytes, indexed)
		_, err2 := drivers.SignedMessageAsSent(bytes, []string{sig})
		_, err3 := drivers.LogMessages(events)
		_, err4 := drivers.SignedMessagesFromRecords(records)
		return map[string]error{"SignedMessage": err1, "SignedMessageAsSent": err2, "LogMessages": err3, "SignedMessagesFromRecords": err4}
	}

	for by, err := range read("") {
		if err != nil {
			t.Errorf("%s refuses an event with nothing after it: %v", by, err)
		}
	}
	signature := string(message[len(raw):])
	for name, after := range map[string]string{
		"its own signature": signature, "an empty group": "-AAA", "a space": " ", "another event": string(log.Raws[2]),
	} {
		for by, err := range read(after) {
			if err == nil {
				t.Errorf("%s takes an event with %s after it", by, name)
			}
		}
	}
	if _, err := drivers.SignedMessage(raw[:len(raw)-1], []string{sig}); err == nil {
		t.Error("an event without its end was taken")
	}

	kept, _ := sent(signature)
	messages, err := drivers.StoredLogMessages(kept)
	if err != nil {
		t.Fatalf("a kept log is not read any more: %v", err)
	}
	if _, err := drivers.VerifiedLogOf(log.SAID(0), messages); err != nil {
		t.Errorf("a kept log does not verify any more: %v", err)
	}
}
