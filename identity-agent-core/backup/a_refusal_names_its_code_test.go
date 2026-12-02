package backup

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"testing"
)

// Each refusal a front end must tell apart carries its own code, found through
// the wrappers a restore puts around it, so a screen keys on the code rather
// than on the English sentence.
func TestEachRefusalNamesItsCode(t *testing.T) {
	// The right words that are not enough: the archive is protected by shares.
	split, _, _ := aSplitArchive(t, 3, 2)
	_, _, err := OpenArchive(split, OpenRequest{Mnemonic: wordsForTest})
	if err == nil {
		t.Fatal("the words alone opened a split archive")
	}
	if got := RefusalCode(err); got != CodeNeedsShares {
		t.Fatalf("needing shares was named %q, want %q (%v)", got, CodeNeedsShares, err)
	}

	// The wrong words, on an archive the words open the envelope of.
	other := "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"
	wordsOnly, _, _ := aSplitArchive(t, 3, 1)
	_, _, err = OpenBootstrap(wordsOnly, OpenRequest{Mnemonic: other})
	if err == nil {
		t.Fatal("the wrong words opened the envelope")
	}
	if got := RefusalCode(err); got != CodeWordsDoNotOpen {
		t.Fatalf("a wrong phrase was named %q, want %q (%v)", got, CodeWordsDoNotOpen, err)
	}

	// And on an archive whose words must open a sealed slot: no key the words
	// give opens one, and that is the same refusal.
	seed, err := MnemonicToBIP39Seed(wordsForTest, "")
	if err != nil {
		t.Fatal(err)
	}
	owner, err := DeriveSealPublicKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	c := aCollectorForAnIdentity(t, "ESealed")
	sealedToOwner, err := c.CreateArchive(CollectOptions{Tiers: []string{TierCritical}}, ExportRequest{
		Mnemonic:         wordsForTest,
		SealToPublicKeys: [][]byte{owner},
		Bundle:           &PayloadBundle{Sections: map[string][]byte{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = OpenArchive(sealedToOwner.Bytes, OpenRequest{Mnemonic: other})
	if err == nil {
		t.Fatal("the wrong words opened a sealed archive")
	}
	if got := RefusalCode(err); got != CodeWordsDoNotOpen {
		t.Fatalf("a sealed archive the words do not open was named %q, want %q (%v)",
			got, CodeWordsDoNotOpen, err)
	}

	// An AND archive opened with no passphrase.
	and := aCollectorForAnIdentity(t, "EAndArchive")
	made, err := and.CreateArchive(CollectOptions{Tiers: []string{TierCritical}}, ExportRequest{
		Mnemonic:   wordsForTest,
		Passphrase: "a second factor",
		Bundle:     &PayloadBundle{Sections: map[string][]byte{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = OpenArchive(made.Bytes, OpenRequest{Mnemonic: wordsForTest})
	if err == nil {
		t.Fatal("an AND archive opened with no passphrase")
	}
	if got := RefusalCode(err); got != CodePassphraseRequired {
		t.Fatalf("a missing passphrase was named %q, want %q (%v)", got, CodePassphraseRequired, err)
	}

	// A machine-signed archive with nothing to check the signature against.
	_, machinePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	arch := anArchive(t)
	if err := SignWithMachineKey(arch, machinePriv); err != nil {
		t.Fatal(err)
	}
	err = CheckWhoWroteIt(arch, nil, nil)
	if err == nil {
		t.Fatal("a machine-signed archive passed with nothing to check it against")
	}
	if got := RefusalCode(err); got != CodeNoRecordOfItsMachines {
		t.Fatalf("no record of the machines was named %q, want %q (%v)",
			got, CodeNoRecordOfItsMachines, err)
	}

	// And an owner's copy from a machine given no owner's key to seal to.
	svc := aServiceOnAPersonsDevice(t.TempDir(), nil)
	if _, err := svc.ExportForTheOwnersDevice(); !errors.Is(err, ErrNoOwnerToSealTo) {
		t.Fatalf("an owner's copy was not refused for having nobody to seal to: %v", err)
	} else if got := RefusalCode(err); got != CodeNoOwnerKeyToSealTo {
		t.Fatalf("no owner key to seal to was named %q, want %q", got, CodeNoOwnerKeyToSealTo)
	}
}

// A code survives the wrappers a restore puts around an open failure, so the
// route that answers the refusal can name it whatever the depth it was found
// at.
func TestACodeSurvivesBeingWrapped(t *testing.T) {
	split, _, _ := aSplitArchive(t, 3, 2)
	_, _, err := OpenArchive(split, OpenRequest{Mnemonic: wordsForTest})
	wrapped := fmt.Errorf("archive open failed: %w", err)
	if got := RefusalCode(wrapped); got != CodeNeedsShares {
		t.Fatalf("a wrapped refusal was named %q, want %q (%v)", got, CodeNeedsShares, wrapped)
	}
}

// An error that is not one of the coded refusals carries no code.
func TestAnErrorThatIsNotARefusalCarriesNoCode(t *testing.T) {
	if got := RefusalCode(errors.New("not an archive")); got != "" {
		t.Fatalf("an ordinary error was named %q", got)
	}
}
