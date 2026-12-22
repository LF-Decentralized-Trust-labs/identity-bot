package backup

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// Nothing may be added to the words-openable envelope without somebody saying
// why.
//
// This is the guard the whole design rests on, and it is the reason the
// bootstrap envelope is a closed list at all. Everything in here is readable
// by anybody holding this identity's backup and its recovery phrase — which
// after the rest of this change is the one remaining thing a stolen phrase
// gets. A field added without thought hands private data back to exactly the
// attacker the shares were introduced to stop.
//
// So this fails when the shape changes, on purpose. Updating it should require
// writing down why a thief may read the new thing.
func TestNothingIsAddedToTheWordsOpenableEnvelopeQuietly(t *testing.T) {
	var got []string
	ty := reflect.TypeOf(WhatTheWordsOpen{})
	for i := 0; i < ty.NumField(); i++ {
		tag := ty.Field(i).Tag.Get("json")
		name := strings.Split(tag, ",")[0]
		if name == "" || name == "-" {
			t.Fatalf("field %s has no json name, so it cannot be reasoned about",
				ty.Field(i).Name)
		}
		got = append(got, name)
	}
	want := append([]string{}, bootstrapFields...)
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf(
			"the words-openable envelope changed shape.\n  now:      %v\n  expected: %v\n\n"+
				"Everything here is readable by anybody holding this identity's backup and "+
				"its recovery phrase. If the new field is a public key, an already-published "+
				"identifier, or policy, add it to bootstrapFields and say so in the doc "+
				"comment. If it is a secret, or if it describes who this identity knows, it "+
				"belongs in the main envelope.", got, want)
	}
}

// The envelope must not carry the things a thief wants.
//
// The field list above is the rule; this is the same rule checked against a
// real envelope, so a secret smuggled inside a permitted field — a private key
// in a "public keys" list, a contact list serialised into policy — is caught
// too.
func TestTheWordsOpenableEnvelopeCarriesNothingWorthStealing(t *testing.T) {
	holder, _ := aHolder(t, "EWitness", "witness")
	bek := make([]byte, 32)
	rand.Read(bek)
	seedKEK := make([]byte, 32)
	rand.Read(seedKEK)

	split := HowTheWayInIsSplit{Needed: 1, Holders: []ShareHolder{holder}}
	sealed, wraps, err := SplitTheWayIn(bek, seedKEK, split)
	if err != nil {
		t.Fatal(err)
	}

	env := WhatTheWordsOpen{
		IdentityAID:             "EMyIdentity",
		Split:                   split,
		SealedShares:            sealed,
		SubsetWraps:             wraps,
		DuressPolicy:            json.RawMessage(`{"hold_for_hours":48}`),
		AuthenticatorPublicKeys: []string{"dGVzdA=="},
	}
	if err := env.Validate(); err != nil {
		t.Fatal(err)
	}

	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}

	// Nor may a share appear unsealed. Each is sealed to one holder, and the
	// point is that this archive cannot produce them.
	for _, s := range sealed {
		if s.WrappedB64 == "" {
			t.Fatal("a share is carried unsealed")
		}
	}
	// The archive key itself must never appear, nor the key the words make.
	// If either did, the words would open everything again and the shares
	// would be decoration. And nothing may name the people this identity
	// knows.
	for _, found := range whatTheEnvelopeGivesAway(t, raw, bek, seedKEK) {
		t.Error(found)
	}
}

// The check above reads the envelope as what it is: field names and readable
// values, in which no word worth stealing may appear, and bytes, sealed or
// public, carried as base64, in which no key may appear. Sealed bytes are
// random, so they are never searched for words: random base64 spells "seed"
// now and then, which says nothing about what the envelope carries.
func TestTheEnvelopeIsSearchedAsWhatItCarries(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	sealedLooking := "sEeDcOnTaCtSq0+/" // decodes to random-looking bytes, spells words
	notSealed := EncodeB64([]byte("{\n \"contacts\": [\"Ann\"]}"))
	keyInside := EncodeB64(append([]byte{0x7f}, key...)) // at no base64 boundary

	for _, c := range []struct {
		name, envelope string
		want           string // what is found, or "" for nothing
	}{
		{"random bytes that spell words", `{"wrapped_b64":"` + sealedLooking + `"}`, ""},
		{"a random public key that spells words", `{"authenticator_public_keys":["` + sealedLooking + `"]}`, ""},
		{"a word in a readable value", `{"duress_policy":{"note":"my contacts"}}`, `note mentions "contacts"`},
		{"a word in a field name", `{"split":{"seed":1}}`, `a field name mentions "seed"`},
		{"readable text carried as base64", `{"nonce_b64":"` + notSealed + `"}`, `nonce_b64, decoded, mentions "contacts"`},
		{"the key inside a sealed value", `{"wrapped_b64":"` + keyInside + `"}`, "wrapped_b64 carries a key"},
		{"the key in a list of public keys", `{"authenticator_public_keys":["` + keyInside + `"]}`, "authenticator_public_keys carries a key"},
		{"the key written into a readable value", `{"duress_policy":{"note":"k=` + EncodeB64(key) + `"}}`, "note carries a key in base64"},
		{"a base64 field that is not base64", `{"public_key_b64":"private!"}`, "public_key_b64 is not base64"},
	} {
		got := whatTheEnvelopeGivesAway(t, []byte(c.envelope), key)
		if c.want == "" && len(got) > 0 || c.want != "" && !slices.ContainsFunc(got, func(f string) bool { return strings.HasPrefix(f, c.want) }) {
			t.Errorf("%s: found %q, want %q", c.name, got, c.want)
		}
	}
}

// whatTheEnvelopeGivesAway reads the envelope raw back and says what in it a
// thief could use: a word worth stealing in a field name or a readable value
// (and in a base64 value that decodes to readable text), and any of keys in
// the bytes of a value that decodes from base64, or written in base64 into
// any value. A value of a field that holds base64 (base64Fields) that does not
// decode is reported too, since what it carries cannot be read as bytes.
func whatTheEnvelopeGivesAway(t *testing.T, raw []byte, keys ...[]byte) []string {
	t.Helper()
	var doc interface{}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var found []string
	words := func(where, text string) {
		for _, leak := range []string{"contacts", "credentials", "private", "seed", "mnemonic"} {
			if strings.Contains(strings.ToLower(text), leak) {
				found = append(found, fmt.Sprintf("%s mentions %q", where, leak))
			}
		}
	}
	var walk func(field string, v interface{})
	walk = func(field string, v interface{}) {
		switch v := v.(type) {
		case map[string]interface{}:
			for name, inner := range v {
				words("a field name", name)
				walk(name, inner)
			}
		case []interface{}:
			for _, inner := range v {
				walk(field, inner)
			}
		case string:
			for _, key := range keys {
				if strings.Contains(v, EncodeB64(key)) {
					found = append(found, fmt.Sprintf("%s carries a key in base64", field))
				}
			}
			b, err := DecodeB64(v)
			if base64Field(field) {
				if err != nil {
					found = append(found, fmt.Sprintf("%s is not base64: %v", field, err))
					return
				}
			} else {
				words(field, v)
			}
			if err != nil {
				return
			}
			for _, key := range keys {
				if bytes.Contains(b, key) {
					found = append(found, fmt.Sprintf("%s carries a key", field))
				}
			}
			if readable(b) {
				words(field+", decoded,", string(b))
			}
		}
	}
	walk("", doc)
	return found
}

// base64Field is whether the envelope's field holds bytes written in base64:
// keys, sealed values and nonces, which are random and so never searched as
// text.
func base64Field(field string) bool {
	return strings.HasSuffix(field, "_b64") || field == "authenticator_public_keys"
}

// readable is whether b is text a person could read: printable UTF-8 of more
// than a few characters, lines and tabs allowed. Sealed bytes of any length
// worth searching never are.
func readable(b []byte) bool {
	if len(b) < 8 || !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if !unicode.IsPrint(r) && !strings.ContainsRune("\n\r\t", r) {
			return false
		}
	}
	return true
}

// A backup that names a holder it has no share for could never be opened by
// that holder, and the owner should learn that when the backup is made.
func TestAHolderWithNoShareIsRefused(t *testing.T) {
	holder, _ := aHolder(t, "EWitness", "witness")
	other, _ := aHolder(t, "EOther", "witness")
	env := WhatTheWordsOpen{
		IdentityAID: "EMyIdentity",
		Split:       HowTheWayInIsSplit{Needed: 1, Holders: []ShareHolder{holder, other}},
		SealedShares: []SealedShare{
			{HolderID: "EWitness", WrappedB64: "x"},
		},
		SubsetWraps: []SubsetWrap{{HolderIDs: []string{"EWitness"}, WrappedB64: "y"}},
	}
	err := env.Validate()
	if err == nil {
		t.Fatal("a holder with no share was accepted")
	}
	if !strings.Contains(err.Error(), "could never take part") {
		t.Fatalf("refused for the wrong reason: %v", err)
	}
}

// The duress policy has to be readable before shares are gathered.
//
// A machine recovering an identity has nothing of its own to read. A policy
// that travelled only in the part needing shares to open could not be
// consulted when deciding whether to release them — and it has already been
// absent from every archive once, through a tier nothing requested, with the
// gate then finding nothing and passing.
func TestTheDuressPolicyTravelsWhereABlankMachineCanReadIt(t *testing.T) {
	found := false
	for _, f := range bootstrapFields {
		if f == "duress_policy" {
			found = true
		}
	}
	if !found {
		t.Fatal("the duress policy is not in the envelope a blank machine can open")
	}
}
