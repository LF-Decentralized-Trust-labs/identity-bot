package backup

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// theOwnersSeed is the seed the test's recovery words produce.
func theOwnersSeed(t *testing.T) []byte {
	t.Helper()
	seed, err := MnemonicToBIP39Seed(wordsForTest, "")
	if err != nil {
		t.Fatal(err)
	}
	return seed
}

// Once the words have opened an archive, a passphrase or a set of shares that
// does not open the rest is refused under its own name, not as the words.
func TestWhatFailsAfterTheWordsOpenedIsNotCalledTheWords(t *testing.T) {
	bundle := func() *PayloadBundle { return &PayloadBundle{Sections: map[string][]byte{}} }
	twoFactor, err := (&Collector{}).CreateArchive(CollectOptions{Tiers: []string{TierCritical}},
		ExportRequest{Mnemonic: wordsForTest, Passphrase: "the second factor", Bundle: bundle()})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = OpenArchive(twoFactor.Bytes, OpenRequest{Mnemonic: wordsForTest, Passphrase: "not it"})
	if !errors.Is(err, ErrPassphraseDidNotOpen) || RefusalCode(err) != CodePassphraseDidNotOpen {
		t.Fatalf("a wrong passphrase was answered %v (code %q), want %q", err, RefusalCode(err), CodePassphraseDidNotOpen)
	}

	split := HowTheWayInIsSplit{Needed: 2}
	for i, id := range []string{"EHolderA", "EHolderB", "EHolderC"} {
		holderSeed := make([]byte, 64)
		holderSeed[0] = byte(i + 1)
		_, pub, err := DeriveSealKeypair(holderSeed)
		if err != nil {
			t.Fatal(err)
		}
		split.Holders = append(split.Holders, ShareHolder{ID: id, Kind: "witness", PublicKeyB64: EncodeB64(pub)})
	}
	shared, err := (&Collector{}).CreateArchive(CollectOptions{Tiers: []string{TierCritical}},
		ExportRequest{Mnemonic: wordsForTest, Split: split, Bundle: bundle()})
	if err != nil {
		t.Fatal(err)
	}
	notAShare := []byte("0123456789abcdef0123456789abcdef")
	_, _, err = OpenArchive(shared.Bytes, OpenRequest{Mnemonic: wordsForTest,
		Shares: map[string][]byte{"EHolderA": notAShare, "EHolderB": notAShare}})
	var bad *ErrSharesDoNotOpen
	if !errors.As(err, &bad) || bad.Gathered != 2 || RefusalCode(err) != CodeSharesDoNotOpen {
		t.Fatalf("enough shares that do not open the archive were answered %v (code %q), want %q",
			err, RefusalCode(err), CodeSharesDoNotOpen)
	}
	if !strings.Contains(err.Error(), "2 share(s) came back, which is enough") {
		t.Fatalf("the refusal no longer says how many shares came back: %v", err)
	}
}

// Words that open no key slot are the words refusal, with its code, whatever
// kind of slot the archive has: a screen asks for the words again on this and
// on nothing else.
func TestWordsThatOpenNoSlotAreTheWordsRefusal(t *testing.T) {
	made, err := (&Collector{}).CreateArchive(CollectOptions{Tiers: []string{TierCritical}},
		ExportRequest{Mnemonic: wordsForTest, Bundle: &PayloadBundle{Sections: map[string][]byte{}}})
	if err != nil {
		t.Fatal(err)
	}
	other := "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"
	_, _, err = OpenArchive(made.Bytes, OpenRequest{Mnemonic: other})
	if !errors.Is(err, ErrWordsDoNotOpen) || RefusalCode(err) != CodeWordsDoNotOpen {
		t.Fatalf("other words on a slot the words open were answered %v (code %q)", err, RefusalCode(err))
	}
	if IsAboutTheFile(err) {
		t.Fatal("wrong words are said to be about the file")
	}
}

// A nonce of the wrong length is refused before use.
func TestANonceOfTheWrongLengthIsRefusedBeforeUse(t *testing.T) {
	key := make([]byte, 32)
	wrapped, _, err := WrapBEK(key, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 8, 16} {
		if _, err := UnwrapBEK(key, wrapped, make([]byte, n)); err == nil || !strings.Contains(err.Error(), "nonce") {
			t.Fatalf("a key was unwrapped with a nonce of %d bytes: %v", n, err)
		}
		if _, err := DecryptPayload(key, wrapped, make([]byte, n)); err == nil || !strings.Contains(err.Error(), "nonce") {
			t.Fatalf("a body was decrypted with a nonce of %d bytes: %v", n, err)
		}
	}
}

// The signature is made over the decoded header, so two files that decode
// alike and differ on disk would both check. One carries a member the decoder
// drops; one carries a duplicate member whose FIRST copy is a lie, so a
// parser taking the first reads something the signature never covered. Both
// are refused, as not in the header's one form, before any key is used.
func TestAFileThatDecodesRightAndReadsWrongIsRefused(t *testing.T) {
	log := oneKeyLog()
	good := ownersOnlyArchive(t, log, log, SnapshotFull).Bytes
	// It reads as written.
	signed, err := ReadSigned(good)
	if err != nil {
		t.Fatalf("the archive as written was refused: %v", err)
	}
	arch := signed.File()
	canonical, err := json.Marshal(arch.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	for _, tampered := range []struct {
		what     string
		manifest []byte
	}{
		{
			"a member the decoder drops",
			append([]byte(`{"a_field_from_the_future":"anything",`), canonical[1:]...),
		},
		{
			"a duplicate member whose first copy is a lie",
			append([]byte(`{"identity_aid":"ESomebodyElse",`), canonical[1:]...),
		},
	} {
		rebuilt := rebuildArchive(t, tampered.manifest, arch.Ciphertext)
		if _, err := ReadSigned(rebuilt); !errors.Is(err, ErrHeaderNotCanonical) && !errors.Is(err, ErrArchiveDamaged) {
			t.Fatalf("%s produced a different file that read as the same signed archive: %v", tampered.what, err)
		}
	}
}

// rebuildArchive frames a manifest and a body the way a file is framed.
func rebuildArchive(t *testing.T, manifest, ciphertext []byte) []byte {
	t.Helper()
	out := append([]byte(IABMagic), 0, 0, 0, 0)
	binary.BigEndian.PutUint32(out[4:8], uint32(len(manifest)))
	out = append(out, manifest...)
	return append(out, ciphertext...)
}

// Every refusal a restore makes of the file itself has its code, and is said
// to be about the file; none of the codes of the writer's mark that format
// versions 1 and 2 carried is answered any more.
func TestEachRefusalOfTheFileNamesItsCode(t *testing.T) {
	for err, want := range map[error]string{
		ErrNotAnArchive:             "not_an_archive",
		ErrArchiveDamaged:           "archive_damaged",
		ErrNewerThanThisSoftware:    "archive_newer_than_this_software",
		ErrHeaderNotCanonical:       "header_not_canonical",
		ErrArchiveNotSigned:         "archive_not_signed",
		ErrCiphertextMismatch:       "ciphertext_mismatch",
		ErrContentKeyMismatch:       "content_key_mismatch",
		ErrNotThisIdentity:          "not_this_identity",
		ErrArchiveNotInLog:          "archive_not_in_log",
		ErrIdentitySignatureInvalid: "identity_signature_invalid",
		ErrNotTheMachinesKey:        "not_the_machines_key",
	} {
		wrapped := errors.Join(errors.New("archive open failed"), err)
		if got := RefusalCode(wrapped); got != want {
			t.Errorf("%v is named %q, want %q", err, got, want)
		}
		if !IsAboutTheFile(wrapped) {
			t.Errorf("%v is not said to be about the file", err)
		}
	}
}
