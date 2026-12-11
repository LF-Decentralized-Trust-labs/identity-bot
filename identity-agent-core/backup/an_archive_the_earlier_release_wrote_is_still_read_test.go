package backup

import (
	"bytes"
	"os"
	"testing"

	"identity-agent-core/keyderivation"
)

// The header of an archive the earlier release wrote, version 1 with its
// writer's mark and signed by its identity, is still read as a signed header,
// and its identity's signature still checks: the bytes are that release's own,
// kept as they were, never written again by this code.
func TestAVersionOneHeaderTheEarlierReleaseWroteIsStillRead(t *testing.T) {
	raw, err := os.ReadFile(versionOneHeaderPath)
	if err != nil {
		t.Fatal(err)
	}
	header, err := ReadSignedHeader(bytes.TrimSuffix(raw, []byte("\n")))
	if err != nil {
		t.Fatalf("the earlier release's version 1 header is not read as signed: %v", err)
	}
	m := header.Manifest()
	if m.FormatVersion != 1 || m.WrittenBy == "" || m.AuthTagB64 == "" {
		t.Fatalf("not the case under test: the header is not version 1 with a writer's mark: %+v", m)
	}
	log := oneKeyLog()
	signer, err := header.SignedBy(func(sn string) (KeyLogPlace, bool) { p, ok := log.places[sn]; return p, ok })
	if err != nil {
		t.Fatalf("the earlier release's version 1 header's signature does not check: %v", err)
	}
	if want := log.places["0"].Keys[0]; signer != want {
		t.Fatalf("it is signed by %s, want %s", signer, want)
	}
}

// A whole archive the earlier release wrote, of a machine with an owner, is
// still read, opened by its owner's key, and checked as a restore by an
// owner's approval checks it: the ciphertext is the one its header names, the
// content key is the one it commits to, and its identity's signature checks
// at its place in the key log.
func TestAWholeArchiveTheEarlierReleaseWroteIsStillOpenedAndChecked(t *testing.T) {
	raw, err := os.ReadFile(versionOneArchivePath)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := ReadSigned(raw)
	if err != nil {
		t.Fatalf("the earlier release's archive is not read as signed: %v", err)
	}
	if m := signed.Manifest(); m.FormatVersion != 1 || m.WrittenBy == "" {
		t.Fatalf("not the case under test: the archive is not version 1 with a writer's mark: %+v", m)
	}
	priv, _, err := keyderivation.MachineOwnerSealKey(bytes.Repeat([]byte{7}, 64), bytes.Repeat([]byte{8}, OwnerBytesLen))
	if err != nil {
		t.Fatal(err)
	}
	bundle, bek, _, err := openArchiveFile(signed.File(), OpenRequest{SealPrivateKey: priv})
	defer wipe(bek)
	if err != nil {
		t.Fatalf("the owner's key does not open the earlier release's archive: %v", err)
	}
	if err := signed.CommitsTo(bek); err != nil {
		t.Fatalf("the earlier release's archive does not commit to its content key: %v", err)
	}
	if got := string(bundle.Sections["identity_state"]); got != `{"aid":"EAid"}` {
		t.Fatalf("the earlier release's archive holds %q", got)
	}
	log := oneKeyLog()
	signer, err := signed.SignedBy(func(sn string) (KeyLogPlace, bool) { p, ok := log.places[sn]; return p, ok })
	if err != nil {
		t.Fatalf("the earlier release's archive's signature does not check: %v", err)
	}
	if want := log.places["0"].Keys[0]; signer != want {
		t.Fatalf("it is signed by %s, want %s", signer, want)
	}
}
