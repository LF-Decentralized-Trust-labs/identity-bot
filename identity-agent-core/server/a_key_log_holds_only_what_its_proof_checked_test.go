package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"identity-agent-core/store"
)

// An identity's key log on a device is the log its proof checked, and
// nothing written before the identity was recorded stays in it (ADR-029
// Amendment 10, decision 4).

// aStrangersRotationOf is a rotation of aid to a key of another seed's,
// signed by that key: what somebody who holds no key of the identity can make.
func aStrangersRotationOf(t *testing.T, aid string) ([]byte, string, string) {
	t.Helper()
	mine := anotherSeedsKey(t, 1)
	rot, err := json.Marshal(map[string]any{"v": "KERI10JSON000160_", "t": "rot",
		"d": "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "i": aid, "s": "1", "p": aid, "kt": "1",
		"k": []string{verkeyOf(mine)}, "nt": "1", "n": []string{digestOfSeed(t, anotherSeedsKey(t, 2))},
		"bt": "0", "br": []string{}, "ba": []string{}, "a": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	return rot, verkeyOf(mine), appSign(t, mine, rot, true)
}

// aRotationTheWordsKeySigns is a rotation of the identity a founded phone
// holds that reveals the words' next key and commits to another seed's key:
// the event the store's rule exists to refuse, prepared by the phone that
// holds the identity and signed with the words' key.
func aRotationTheWordsKeySigns(t *testing.T, phone *CoreServer, aid string) ([]byte, string, string) {
	t.Helper()
	k1 := theWordsKey(t, 1)
	code, out := call(t, phone, phone.handlePrepareEvent, "/api/events/prepare", map[string]any{
		"aid": aid, "t": "rot", "k": []string{verkeyOf(k1)}, "kt": "1",
		"n": []string{digestOfSeed(t, anotherSeedsKey(t, 2))}, "nt": "1",
		"after": map[string]string{"s": "0", "d": aid}})
	if code != http.StatusOK {
		t.Fatalf("prepare: %d %v", code, out)
	}
	rot := preparedBytes(t, out)
	return rot, verkeyOf(k1), appSign(t, k1, rot, true)
}

func storedAsGiven(aid string, sn int, says string, raw []byte, key, sig string) map[string]any {
	return map[string]any{"aid": aid, "sequence_number": sn, "event_type": says, "event_json": string(raw),
		"public_key": key, "raw_bytes_b64": base64.StdEncoding.EncodeToString(raw),
		"cesr_signature": sig, "signatures": []string{sig}}
}

// The route that stores an event as given stores no establishment event of
// an identity this device does not hold: on a device that holds none, any
// identity's could become the one it holds. Whatever type the request says,
// it is refused, and nothing is written. A device that holds an identity
// stores none of another's either.
func TestTheStoreRouteKeepsNoEstablishmentEventOfAnIdentityNotHeld(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatal(w.Body)
	}
	aid := foundsWithTheWordsKey(t, phone)
	theWords, wordsKey, wordsSig := aRotationTheWordsKeySigns(t, phone, aid)
	strangers, strangersKey, strangersSig := aStrangersRotationOf(t, aid)

	fresh := aStartedDevice(t, rl)
	if w := handsOver(t, fresh); w.Code != http.StatusCreated {
		t.Fatal(w.Body)
	}
	for what, ev := range map[string]struct {
		raw       []byte
		key, sig  string
		sn        int
		saysWhich string
	}{
		"a stranger's rotation":                     {strangers, strangersKey, strangersSig, 1, "rot"},
		"a stranger's rotation at a later place":    {strangers, strangersKey, strangersSig, 7, "rot"},
		"a stranger's rotation filed as an ixn":     {strangers, strangersKey, strangersSig, 1, "ixn"},
		"the words' key committing to another seed": {theWords, wordsKey, wordsSig, 1, "rot"},
	} {
		code, out := call(t, fresh, fresh.handleStoreEvent, "/api/store/event",
			storedAsGiven(aid, ev.sn, ev.saysWhich, ev.raw, ev.key, ev.sig))
		if code != http.StatusConflict || out["code"] != notTheIdentityHeldCode {
			t.Fatalf("%s, on a device that holds no identity: %d %v", what, code, out)
		}
		if events, _ := fresh.DataStore.GetEvents(aid); len(events) != 0 {
			t.Fatalf("%s: %d events were written", what, len(events))
		}
	}

	// A device that holds an identity stores no establishment event of
	// another.
	other := "EOtherIdentityThisDeviceDoesNotHoldAAAAAAAAA"
	raw, key, sig := aStrangersRotationOf(t, other)
	code, out := call(t, phone, phone.handleStoreEvent, "/api/store/event", storedAsGiven(other, 1, "rot", raw, key, sig))
	if code != http.StatusConflict || out["code"] != notTheIdentityHeldCode {
		t.Fatalf("another identity's rotation, on a device that holds one: %d %v", code, out)
	}
	if events, _ := phone.DataStore.GetEvents(other); len(events) != 0 {
		t.Fatalf("%d events of another identity were written", len(events))
	}
}

// Rows of an identity written into the key log before the identity is
// recorded (by any door: a store this build did not write, or the store
// itself) are not kept once it is: the first record makes the stored log the
// log its proof checked. Both forms are tried: a stranger's rotations at two places,
// and a rotation the words' key signs that commits to another seed. The
// restore then succeeds, the engine holds the founding alone, and the record
// cannot be moved to the stranger's key.
func TestRowsStoredBeforeTheIdentityIsRecordedAreNotKeptInItsLog(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatal(w.Body)
	}
	aid := foundsWithTheWordsKey(t, phone)
	archive, _ := theCopyKeptOnTheDevice(t, phone, "kept-first.iab")
	theWords, wordsKey, wordsSig := aRotationTheWordsKeySigns(t, phone, aid)
	strangers, strangersKey, strangersSig := aStrangersRotationOf(t, aid)

	for what, rows := range map[string][]map[string]any{
		"a stranger's rotations": {
			storedAsGiven(aid, 1, "rot", strangers, strangersKey, strangersSig),
			storedAsGiven(aid, 7, "rot", strangers, strangersKey, strangersSig),
		},
		"a rotation the words' key signs to another seed": {
			storedAsGiven(aid, 1, "rot", theWords, wordsKey, wordsSig),
		},
	} {
		t.Run(what, func(t *testing.T) {
			fresh := aStartedDevice(t, rl)
			for _, row := range rows {
				b, _ := json.Marshal(row)
				var rec store.EventRecord
				if err := json.Unmarshal(b, &rec); err != nil {
					t.Fatal(err)
				}
				if err := fresh.DataStore.SaveEvent(rec); err != nil {
					t.Fatalf("the row could not be planted: %v", err)
				}
			}
			w := restoreThrough(t, fresh, archive, sealTestMnemonic, nil)
			if w.Code != http.StatusOK {
				t.Fatalf("the restore: %d %s", w.Code, w.Body)
			}
			// The log is what a clean device restored from the same archive
			// holds: the founding and the rotation the recovery makes, at
			// the words' keys, and none of the rows planted.
			events, _ := fresh.DataStore.GetEvents(aid)
			if len(events) != 2 {
				t.Fatalf("the log holds %d events", len(events))
			}
			for _, e := range events {
				raw, _ := base64.StdEncoding.DecodeString(e.RawBytesB64)
				if string(raw) == string(strangers) || string(raw) == string(theWords) {
					t.Fatalf("a planted row is in the log at %d", e.SequenceNumber)
				}
			}
			if kel, err := fresh.KeriDriver.GetKel(aid); err != nil || kel == nil || len(kel.KEL) != 2 {
				t.Fatalf("the engine does not hold the restored log (%v)", err)
			}
			if own, _ := fresh.DataStore.GetIdentity(); own == nil || own.KeyGeneration != 1 ||
				own.PublicKey != verkeyOf(theWordsKey(t, 1)) {
				t.Fatalf("the record is %+v", own)
			}
			if err := fresh.keyCanSign(); err != nil {
				t.Fatalf("the device cannot sign as its identity: %v", err)
			}
			own, _ := fresh.DataStore.GetIdentity()
			moved := *own
			moved.PublicKey = strangersKey
			moved.NextKeyDigest = digestOfSeed(t, anotherSeedsKey(t, 2))
			if err := fresh.DataStore.SaveIdentity(moved); !errors.Is(err, store.ErrRecordDoesNotFollowItsKeyLog) {
				t.Fatalf("the record was moved to the stranger's key: %v", err)
			}
		})
	}
}
