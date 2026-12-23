package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/contractcheck"
	"identity-agent-core/internal/oneform"
	"identity-agent-core/login"
)

// The published vectors of an owner giving their backup key
// (contracts/owner-backup-key/owner-backup-key.md): statements and receipts
// worked from fixed inputs, which the code here reproduces exactly.
const ownerBackupKeyVectorsFile = "../contracts/owner-backup-key/owner-backup-key-vectors.json"

type ownerBackupKeyOrganisation struct {
	Identifier string `json:"identifier"`
	NewestSAID string `json:"newest_said"`
	NewestSN   uint64 `json:"newest_sn"`
	// Keys are those its newest establishment event lists, its Identity
	// Agent's own first, and SeedsHex what each is made from.
	Keys     []string `json:"keys"`
	SeedsHex []string `json:"seeds_hex"`
	Owners   []string `json:"owners"`
	// Ask is the text of the one Ask it has open.
	Ask string `json:"ask"`
}

type ownerBackupKeyStatementVector struct {
	Name      string `json:"name"`
	Statement string `json:"statement"`
	Signature string `json:"signature"`
	Refused   string `json:"refused"`
}

type ownerBackupKeyReceiptVector struct {
	Name         string `json:"name"`
	ForStatement string `json:"for_statement"`
	Receipt      string `json:"receipt"`
	Signature    string `json:"signature"`
	Believed     bool   `json:"believed"`
}

type ownerBackupKeyVectorSet struct {
	About        string                          `json:"about"`
	Organisation ownerBackupKeyOrganisation      `json:"organisation"`
	Statements   []ownerBackupKeyStatementVector `json:"statements"`
	Receipts     []ownerBackupKeyReceiptVector   `json:"receipts"`
}

func writtenOwnerBackupKeyVectors(t *testing.T) ownerBackupKeyVectorSet {
	t.Helper()
	digest := func(s string) string { return iacrypto.Blake3QB64Must([]byte(s)) }
	org := ownerBackupKeyOrganisation{Identifier: digest("the organisation"), NewestSAID: digest("its newest establishment event"),
		NewestSN: 26, Owners: []string{digest("the first owner"), digest("the second owner")},
		Ask: `{"agent":"` + digest("the organisation") + `","nonce":"a-published-example","t":11,"v":"ASK1"}`}
	var seeds [][]byte
	for _, b := range []byte{0x10, 0x40, 0x70} {
		seed := ownerConsentSeed(b)
		seeds = append(seeds, seed)
		org.SeedsHex = append(org.SeedsHex, hex.EncodeToString(seed))
		org.Keys = append(org.Keys, iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)))
	}
	machine, first, second := seeds[0], seeds[1], seeds[2]
	set := ownerBackupKeyVectorSet{Organisation: org,
		About: "Statements by which an owner gives the public key an organisation's backups are sealed to for them, and the " +
			"receipts the organisation's Identity Agent answers (owner-backup-key.md). A statement is refused with the first " +
			"reason that needs only what this file states, or with none. A receipt is believed or not by the device that sent for_statement."}
	_, pub, err := backup.DeriveSealKeypair(bytes.Repeat([]byte{5}, 64))
	if err != nil {
		t.Fatal(err)
	}
	right := aBackupKeyStatement{Organisation: org.Identifier, PriorSAID: org.NewestSAID, PriorSN: org.NewestSN, OwnerAID: org.Owners[1],
		PublicKeyB64: backup.EncodeB64(pub), OwnerBytesB64: backup.EncodeB64(bytes.Repeat([]byte{6}, backup.OwnerBytesLen)), Ask: digest(org.Ask)}
	sign := func(text string, seed []byte) string {
		sig, err := login.SignString(text, seed)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	addText := func(name, text string, seed []byte, refused string) {
		set.Statements = append(set.Statements, ownerBackupKeyStatementVector{Name: name, Statement: text, Signature: sign(text, seed), Refused: refused})
	}
	add := func(name string, change func(*aBackupKeyStatement), seed []byte, refused string) string {
		st := right
		if change != nil {
			change(&st)
		}
		text, err := st.text()
		if err != nil {
			t.Fatal(err)
		}
		addText(name, string(text), seed, refused)
		return string(text)
	}
	given := add("the second owner gives their key", nil, second, "")
	firsts := add("the first owner gives theirs", func(s *aBackupKeyStatement) { s.OwnerAID = org.Owners[0] }, first, "")
	add("signed by the other owner", nil, first, backupKeyRefusedBadSignature)
	add("signed by the Identity Agent itself", nil, machine, backupKeyRefusedBadSignature)
	add("the second owner names the first", func(s *aBackupKeyStatement) { s.OwnerAID = org.Owners[0] }, second, backupKeyRefusedBadSignature)
	add("from somebody the log does not name", func(s *aBackupKeyStatement) { s.OwnerAID = digest("nobody") }, second, backupKeyRefusedNotAnOwner)
	add("for another organisation", func(s *aBackupKeyStatement) { s.Organisation = digest("another organisation") }, second, backupKeyRefusedOtherOrg)
	add("at an earlier event", func(s *aBackupKeyStatement) { s.PriorSAID, s.PriorSN = digest("an earlier event"), 25 }, second, backupKeyRefusedLogDiffers)
	add("the newest event under another number", func(s *aBackupKeyStatement) { s.PriorSN = 25 }, second, backupKeyRefusedLogDiffers)
	add("for another Ask", func(s *aBackupKeyStatement) { s.Ask = digest("another Ask") }, second, backupKeyRefusedAskNotOpen)
	add("a key that gives an all-zero secret", func(s *aBackupKeyStatement) { s.PublicKeyB64 = backup.EncodeB64(make([]byte, 32)) }, second, backupKeyRefusedMalformed)
	add("a key one byte short", func(s *aBackupKeyStatement) { s.PublicKeyB64 = backup.EncodeB64(pub[:31]) }, second, backupKeyRefusedMalformed)
	add("no owner bytes", func(s *aBackupKeyStatement) { s.OwnerBytesB64 = "" }, second, backupKeyRefusedMalformed)
	addText("a field added", strings.Replace(given, "{", `{"a":"b",`, 1), second, backupKeyRefusedMalformed)
	addText("the number written with a leading zero", strings.Replace(given, `"prior_sn":"1a"`, `"prior_sn":"01a"`, 1), second, backupKeyRefusedMalformed)
	addText("whitespace", strings.Replace(given, `","`, `", "`, 1), second, backupKeyRefusedMalformed)
	addText("a field given twice", strings.Replace(given, `{"ask":`, `{"ask":"`+digest("another Ask")+`","ask":`, 1), second, backupKeyRefusedMalformed)
	addText("another role", strings.Replace(given, backupKeyStatementRole, "an_owner_gives_something_else", 1), second, backupKeyRefusedMalformed)

	receipt := func(name, organisation, of string, seed []byte, believed bool) {
		text, err := backupKeyReceiptText(organisation, of)
		if err != nil {
			t.Fatal(err)
		}
		set.Receipts = append(set.Receipts, ownerBackupKeyReceiptVector{Name: name, ForStatement: given, Receipt: string(text),
			Signature: sign(string(text), seed), Believed: believed})
	}
	receipt("the receipt for the statement", org.Identifier, given, machine, true)
	receipt("a receipt for another statement", org.Identifier, firsts, machine, false)
	receipt("signed by an owner", org.Identifier, given, first, false)
	receipt("from another organisation", digest("another organisation"), given, machine, false)
	other, err := oneform.Text(map[string]string{"role": "something_else", "organisation": org.Identifier, "statement": digest(given)})
	if err != nil {
		t.Fatal(err)
	}
	set.Receipts = append(set.Receipts, ownerBackupKeyReceiptVector{Name: "another role", ForStatement: given, Receipt: string(other), Signature: sign(string(other), machine)})
	return set
}

// judgeOwnerBackupKeyStatement is the checks of owner-backup-key.md that need
// only what the file states, over the code's own reading of a statement.
func judgeOwnerBackupKeyStatement(org ownerBackupKeyOrganisation, v ownerBackupKeyStatementVector) string {
	st, err := readTheBackupKeyStatement(v.Statement)
	at := slices.Index(org.Owners, st.OwnerAID)
	switch {
	case err != nil:
		return backupKeyRefusedMalformed
	case st.Ask != askDigest([]byte(org.Ask)):
		return backupKeyRefusedAskNotOpen
	case st.Organisation != org.Identifier:
		return backupKeyRefusedOtherOrg
	case st.PriorSAID != org.NewestSAID || st.PriorSN != org.NewestSN:
		return backupKeyRefusedLogDiffers
	case at < 0:
		return backupKeyRefusedNotAnOwner
	}
	pub, err := login.DecodeVerkey(org.Keys[1+at])
	if err != nil {
		return err.Error()
	}
	if ok, err := login.VerifyString(v.Statement, v.Signature, pub); err != nil || !ok {
		return backupKeyRefusedBadSignature
	}
	return ""
}

func TestThePublishedOwnerBackupKeyVectorsHold(t *testing.T) {
	want := writtenOwnerBackupKeyVectors(t)
	if contractcheck.Writing(t) {
		raw, err := json.MarshalIndent(want, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ownerBackupKeyVectorsFile, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	published, err := os.ReadFile(ownerBackupKeyVectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	var set ownerBackupKeyVectorSet
	if err := json.Unmarshal(published, &set); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(set, want) {
		re, _ := json.MarshalIndent(want, "", "  ")
		t.Fatalf("the published vectors are not what this code produces:\n file:\n%s\n recomputed:\n%s", published, re)
	}
	for _, v := range set.Statements {
		if why := judgeOwnerBackupKeyStatement(set.Organisation, v); why != v.Refused {
			t.Errorf("%s: judged %q, the file says %q", v.Name, why, v.Refused)
		}
	}
	machine, err := login.DecodeVerkey(set.Organisation.Keys[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range set.Receipts {
		if got := theReceiptIsFor(set.Organisation.Identifier, v.ForStatement, aBackupKeyReceipt{Receipt: v.Receipt, Signature: v.Signature}, machine); got != v.Believed {
			t.Errorf("%s: believed %v, the file says %v", v.Name, got, v.Believed)
		}
	}
}

func TestTheOwnerBackupKeyVectorsAreCheckedIndependently(t *testing.T) {
	contractcheck.IndependentlyWith(t, "../contracts/check_owner_backup_key_vectors.py", ownerBackupKeyVectorsFile, "blake3")
}
