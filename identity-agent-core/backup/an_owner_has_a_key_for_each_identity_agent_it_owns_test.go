package backup

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"identity-agent-core/keyderivation"
)

// Each owner identity has a key of its own, never the owner's own key or a
// utility app's: two owner identities' bytes make two keys from one root.
func TestEachOwnerIdentityHasItsOwnKey(t *testing.T) {
	seed := seedFor(t, readIdentityKeyVectors(t).Phrases[0].Mnemonic)
	_, own, _ := DeriveSealKeypair(seed)
	_, app, _ := DeriveAppSealKeypair(seed, "EExampleAppAID0000000000000000000000000000", 1)
	_, a, err := keyderivation.MachineOwnerSealKey(seed, bytes.Repeat([]byte{0xa1}, OwnerBytesLen))
	if err != nil {
		t.Fatal(err)
	}
	_, b, err := keyderivation.MachineOwnerSealKey(seed, bytes.Repeat([]byte{0xb2}, OwnerBytesLen))
	if err != nil {
		t.Fatal(err)
	}
	for name, k := range map[string][]byte{"the next owner identity's": b, "the owner's own": own, "a utility app's": app} {
		if bytes.Equal(a, k) {
			t.Fatalf("an owner identity's key is %s key", name)
		}
	}
}

// sealedTo is an archive whose only way in is a slot sealed to pub.
func sealedTo(t *testing.T, pub []byte) []byte {
	t.Helper()
	res, err := (&Collector{DataDir: t.TempDir()}).CreateArchive(
		CollectOptions{Tiers: []string{TierCritical}},
		ExportRequest{
			Bundle:           &PayloadBundle{Ordered: []PayloadSection{{Name: "test", Data: []byte("an owned machine's data")}}},
			SealToPublicKeys: [][]byte{pub},
		})
	if err != nil {
		t.Fatal(err)
	}
	return res.Bytes
}

// sealedWithOwnerBytes is an archive sealed to the owner identity made from
// ownerBytes under the words' root, with the bytes in its header.
func sealedWithOwnerBytes(t *testing.T, root, ownerBytes []byte) []byte {
	t.Helper()
	_, pub, err := keyderivation.MachineOwnerSealKey(root, ownerBytes)
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&Collector{DataDir: t.TempDir()}).CreateArchive(
		CollectOptions{Tiers: []string{TierCritical}},
		ExportRequest{
			Bundle:           &PayloadBundle{Ordered: []PayloadSection{{Name: "test", Data: []byte("an owned machine's data")}}},
			SealToPublicKeys: [][]byte{pub},
			SealToOwnerBytes: [][]byte{ownerBytes},
		})
	if err != nil {
		t.Fatal(err)
	}
	return res.Bytes
}

// The phrase alone opens an archive sealed to an owner identity made from
// drawn bytes, from the bytes in its header and nothing searched; the header
// says version 2; one owner identity's key opens only its own machine's
// archive; and a slot whose header carries no bytes is not searched for.
func TestThePhraseAloneFindsTheOwnerKey(t *testing.T) {
	mnemonic := readIdentityKeyVectors(t).Phrases[0].Mnemonic
	seed := seedFor(t, mnemonic)
	bytesA, bytesB := bytes.Repeat([]byte{0xa1}, OwnerBytesLen), bytes.Repeat([]byte{0xb2}, OwnerBytesLen)
	archA := sealedWithOwnerBytes(t, seed, bytesA)
	if _, m, err := OpenArchive(archA, OpenRequest{Mnemonic: mnemonic}); err != nil {
		t.Fatalf("the phrase did not open an archive sealed to an owner identity with its bytes: %v", err)
	} else if m.FormatVersion != 2 {
		t.Fatalf("an archive whose slot carries owner bytes is format %d, not 2", m.FormatVersion)
	}
	privA, _, _ := keyderivation.MachineOwnerSealKey(seed, bytesA)
	privB, _, _ := keyderivation.MachineOwnerSealKey(seed, bytesB)
	if _, _, err := OpenArchive(archA, OpenRequest{SealPrivateKey: privA}); err != nil {
		t.Fatalf("machine A's key does not open machine A's archive: %v", err)
	}
	if _, _, err := OpenArchive(archA, OpenRequest{SealPrivateKey: privB}); err == nil {
		t.Fatal("machine B's key opened machine A's archive")
	}

	// Another person's words do not open it from the same bytes.
	other := seedFor(t, readIdentityKeyVectors(t).Phrases[1].Mnemonic)
	if _, _, err := OpenArchive(sealedWithOwnerBytes(t, other, bytesA), OpenRequest{Mnemonic: mnemonic}); !errors.Is(err, ErrNoSealKeyFromTheseWords) {
		t.Fatalf("another root's archive with the same bytes was answered with %v", err)
	}

	// A slot sealed to an owner key with no bytes in the header is not opened
	// by the words: nothing in the header says which owner identity's key it
	// is, and nothing is searched for it. The device that holds the key still
	// opens it.
	_, pubNoBytes, _ := keyderivation.MachineOwnerSealKey(seed, bytesB)
	noBytes := sealedTo(t, pubNoBytes)
	if _, _, err := OpenArchive(noBytes, OpenRequest{Mnemonic: mnemonic}); !errors.Is(err, ErrNoSealKeyFromTheseWords) {
		t.Fatalf("a slot with no owner bytes was answered with %v", err)
	}
	if _, _, err := OpenArchive(noBytes, OpenRequest{SealPrivateKey: privB}); err != nil {
		t.Fatalf("the key a slot is sealed to does not open it: %v", err)
	}
}

// Owner bytes go one with each key, in one spelling, none repeated.
func TestOwnerBytesGoOneWithEachKey(t *testing.T) {
	k := EncodeB64(bytes.Repeat([]byte{1}, X25519KeyLen))
	b := EncodeB64(bytes.Repeat([]byte{2}, OwnerBytesLen))
	for name, c := range map[string]struct{ keys, owners []string }{
		"too few":    {[]string{k, k}, []string{b}},
		"too short":  {[]string{k}, []string{EncodeB64([]byte{1, 2, 3})}},
		"not base64": {[]string{k}, []string{"not base64!"}},
		"unpadded":   {[]string{k}, []string{strings.TrimRight(b, "=")}},
		"repeated":   {[]string{k, k}, []string{b, b}},
	} {
		if err := CheckSealOwnerBytes(c.keys, c.owners); err == nil {
			t.Errorf("%s: owner bytes were taken", name)
		}
	}
	if err := CheckSealOwnerBytes([]string{k, k}, []string{b, ""}); err != nil {
		t.Fatalf("a key with no owner bytes beside one with bytes was refused: %v", err)
	}
	if err := CheckSealOwnerBytes([]string{k}, nil); err != nil {
		t.Fatal(err)
	}
}

// An archive with more sealed slots than a restore tries is refused before
// any is tried.
func TestAnArchiveWithTooManySealedSlotsIsRefused(t *testing.T) {
	mnemonic := readIdentityKeyVectors(t).Phrases[0].Mnemonic
	var pubs [][]byte
	for i := 0; i <= MaxSealedSlots; i++ {
		priv := make([]byte, X25519KeyLen)
		priv[0], priv[1] = byte(i), 1
		pub, err := PublicFromPrivate(priv)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, pub)
	}
	res, err := (&Collector{DataDir: t.TempDir()}).CreateArchive(
		CollectOptions{Tiers: []string{TierCritical}},
		ExportRequest{
			Bundle:           &PayloadBundle{Ordered: []PayloadSection{{Name: "test", Data: []byte("data")}}},
			SealToPublicKeys: pubs,
		})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenArchive(res.Bytes, OpenRequest{Mnemonic: mnemonic}); !errors.Is(err, ErrTooManySealedSlots) {
		t.Fatalf("an archive with %d sealed slots was answered with %v", len(pubs), err)
	}
}

// Where one root opens two slots of a header, an owner's device finds the slot
// that carries the bytes it holds, wherever it is, and otherwise answers with
// the first slot that opens, so a caller can say its bytes are not its own.
func TestAnOwnersSlotIsFoundAmongOthersTheSameRootOpens(t *testing.T) {
	root := seedFor(t, readIdentityKeyVectors(t).Phrases[0].Mnemonic)
	first, mine := bytes.Repeat([]byte{0x11}, OwnerBytesLen), bytes.Repeat([]byte{0x22}, OwnerBytesLen)
	var pubs [][]byte
	for _, b := range [][]byte{first, mine} {
		_, pub, err := keyderivation.MachineOwnerSealKey(root, b)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, pub)
	}
	res, err := (&Collector{DataDir: t.TempDir()}).CreateArchive(CollectOptions{Tiers: []string{TierCritical}},
		ExportRequest{Bundle: &PayloadBundle{Ordered: []PayloadSection{{Name: "test", Data: []byte("data")}}},
			SealToPublicKeys: pubs, SealToOwnerBytes: [][]byte{first, mine}})
	if err != nil {
		t.Fatal(err)
	}
	if _, got, ok := OwnerSlotOpenedFromItsBytes(res.Manifest, root, mine); !ok || !bytes.Equal(got, mine) {
		t.Fatalf("the owner's own slot, second in the header, was not found: %x", got)
	}
	if _, got, ok := OwnerSlotOpenedFromItsBytes(res.Manifest, root, bytes.Repeat([]byte{0x33}, OwnerBytesLen)); !ok || !bytes.Equal(got, first) {
		t.Fatalf("with no slot of its own, the first slot that opens was not answered: %x", got)
	}
}

// A header that carries owner bytes but says version 1 is not opened: a
// reader of version 1 would not know to read them, so this software never
// writes one.
func TestAHeaderWithOwnerBytesThatSaysVersionOneIsNotOpened(t *testing.T) {
	mnemonic := readIdentityKeyVectors(t).Phrases[0].Mnemonic
	raw := sealedWithOwnerBytes(t, seedFor(t, mnemonic), bytes.Repeat([]byte{0x5a}, OwnerBytesLen))
	arch, err := DecodeArchive(raw)
	if err != nil {
		t.Fatal(err)
	}
	arch.Manifest.FormatVersion = formatVersionOne
	changed, err := EncodeArchive(arch)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenArchive(changed, OpenRequest{Mnemonic: mnemonic}); err == nil || !strings.Contains(err.Error(), "never carries them") {
		t.Fatalf("a version 1 header with owner bytes was answered %v", err)
	}
}
